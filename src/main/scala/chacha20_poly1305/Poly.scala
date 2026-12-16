/*
 * Hardware Accelerator for Poly1305 Message Authentication Code (MAC)
 *
 * Author: Hannah Jasmin Heile
 * 
 * Modular Arithmetic: https://www.geeksforgeeks.org/engineering-mathematics/modular-arithmetic/
 * Congruence Relation: https://en.wikipedia.org/wiki/Congruence_relation
 *
 *
 */

package chacha20_poly1305

import chisel3._
import chisel3.util._

// Interface for the Stream
// TODO: Add to ChaCha component as well, to improve incomplete word handling! (next Milestone)
class StreamWord extends Bundle {
  val data = UInt(32.W)         // same width as chacha component
  val validBytes = UInt(3.W)    // 0 - 7, but everything above 4 is illegal, a byte is the smallest unit in texts
  val last = Bool()             // true if this is the last word of the current message
}

// TODO: What about empty messages? Then the tag is just s -> might need additional message start / end
class Poly extends Module {
  val io = IO(new Bundle {
    val keyLoad = Flipped(Decoupled(UInt(32.W)))              // one-time key
    val messageStream = Flipped(Decoupled(new StreamWord))    // Stream in from chachaBlock, 4 cycles to build one 16 B block
    val tag = Decoupled(UInt(128.W))
    val busy = Output(Bool())
  })

  io.tag.valid := false.B
  io.tag.bits := 0.U
  val active = RegInit(false.B)
  io.busy := active

  object State extends ChiselEnum {
      val Kickoff, Accumulate, Output = Value
    }
  val state = RegInit(State.Kickoff)

  // One-Time Key-Management
  val r = RegInit(VecInit(Seq.fill(4)(0.U(32.W))))    // needs to be done loading when the first block has to be processed
  val s = RegInit(VecInit(Seq.fill(4)(0.U(32.W))))    // only needs to be done loading after accumulation is done
  val keyIndex = RegInit(0.U(2.W))                    // represent indices 0-3 (for r and s)
  val rReady = RegInit(false.B)
  val sReady = RegInit(false.B)
  io.keyLoad.ready := !rReady || !sReady

  // Block Management
  val blockBuf = RegInit(VecInit(Seq.fill(4)(0.U.asTypeOf(new StreamWord))))  // Shift Register as input buffer with zero-init StreamWords
  val wordCounter = RegInit(0.U(4.W))                                         // represent values 1 to 4
  val blockPending = RegInit(false.B)                                         // kicks of calculation

  // we are ready to take in data as long as the bockBuf is not full
  io.messageStream.ready := !(state === State.Output) && (wordCounter < 4.U) && !blockPending

  // Calculation Management
  val acc = RegInit(0.U(130.W))               // mod (2 ^ 130) - 5
  val p = ((BigInt(1) << 130) - 5).U(130.W)   // predefined prime       // We might not need that with the modulo folding

  switch(state) {
    is(State.Kickoff) {                  
      // Load and clamp r
      when(io.keyLoad.fire && !rReady) {
        active := true.B

        when(keyIndex === 0.U) {
          r(keyIndex) := io.keyLoad.bits & "h0fffffff".U
        }.otherwise {
          r(keyIndex) := io.keyLoad.bits & "h0ffffffc".U
        }

        when(keyIndex === 3.U) {
          keyIndex := 0.U
          rReady := true.B
        }.otherwise {
          keyIndex := keyIndex + 1.U
        }
      }

      // Load s if r is done loading but we are not in the next state yet
      when(io.keyLoad.fire && rReady && !sReady) {
        s(keyIndex) := io.keyLoad.bits

        when(keyIndex === 3.U) {
          sReady := true.B
        }.otherwise {
          keyIndex := keyIndex + 1.U
        }
      }

      // Load first block
      when(io.messageStream.fire && !blockPending) {
        active := true.B
        blockBuf(wordCounter) := io.messageStream.bits
        wordCounter := wordCounter + 1.U

        when(wordCounter === 3.U || io.messageStream.bits.last) {
          blockPending := true.B
        }
      }

      // Start accumulation as soon as r is present and the first block is fully loaded
      when(rReady && blockPending) {
        state := State.Accumulate
      }

    }
    is(State.Accumulate) {
      // Load s while starting to accumulate
      when(io.keyLoad.fire && !sReady) {
        s(keyIndex) := io.keyLoad.bits

        when(keyIndex === 3.U) {
          sReady := true.B
        }.otherwise {
          keyIndex := keyIndex + 1.U
        }
      }

      // Loading the next blocks
      when(io.messageStream.fire && !blockPending) {
        blockBuf(wordCounter) := io.messageStream.bits
        wordCounter := wordCounter + 1.U

        when(wordCounter === 3.U || io.messageStream.bits.last) {
          blockPending := true.B
        }
      }

      // Processing blocks
      when(blockPending) {
        // copy r to be a 128 bit number
        // thanks to the clamping tho, r < 2^124 (4 MSBs set to 0)
        val r124 = Cat(r(3), r(2), r(1), r(0))(123,0)

        // build 129 bit number for poly block
        var blockExpr: UInt = 0.U(129.W)
        val totalValidBytes = blockBuf.map(_.validBytes.pad(5)).reduce(_ + _)
        for (i <- 0 until 4) {
          val validBytes = blockBuf(i).validBytes

          // making sure that we only see valid values in the occupied entries
          when(i.U < wordCounter) {
            when(!blockBuf(i).last) {
              assert(validBytes === 4.U, "Number of validBytes on non-last words has to be 4.")
            }.otherwise {
              assert(validBytes >= 1.U && validBytes <= 4.U, "Number of validBytes on last word must be at least 1 and may not exceed 4.")
            }
          }

          val validByteMask = ((1.U(33.W) << validBytes * 8.U) - 1.U)(31,0)   // all ones in the positions of the validBytes
          val data = blockBuf(i).data & validByteMask                         // ensuring we only work with the valid data
          blockExpr = blockExpr | (data.pad(129) << (i*32))                   // putting it into the correct position in the block
        }

        // Setting the 1-bit after the last valid byte
        blockExpr = blockExpr | (1.U(129.W) << (totalValidBytes * 8.U)) 

        val block = Wire(UInt(129.W))
        block := blockExpr

        // carry - aware addition leads to 131 bits for acc +& block and multiplication produces the sum of the widths => 124 + 131 = 255 bits
        val newVal = r124 * (acc +& block)

        // THEORY:
        // Instead of using the modulo operation we make use of the congruenz 2^130 ≡ 5 (mod p)
        // by splitting the newVal at bit 130, replacing 2^130 by 5 and doing this until the result is close enough to p for substraction
        // i) fstFold = newVal(129, 0) + 2^130 * newVal(254, 130) ≡ newVal(129, 0) + 5 * newVal(254, 130) 
        //            < 2^130 + 5 * 2^125 = 2^125*(32+5) = 2^125 * 37 < 2^125 * 2^6 = 2^131 (Chisel width inference leads to 131 bit)
        // ii) sndFold = fstFold(129, 0) + 2^130 * fstFold(130) ≡ fstFold(129, 0) + 5 * fstFold(130)
        //            <  2^130 + 5 * 1 = 2^130 + 5
        // After two folds the result is small enough, that one conditional substraction of p = 2^130 - 5 is enough to get the remainder
        // 5 * x = 4 * x + x =  (x << 2) + x

        val fstFold = newVal(129, 0) +& (newVal(254, 130) << 2) +& newVal(254, 130) 
        assert(fstFold < (BigInt(1) << 131).U(132.W), "Assumed bound of first fold violated")
        val sndFold = fstFold(129, 0) +& (fstFold(130) << 2) +& fstFold(130)
        assert(sndFold < (p +& 10.U), "Assumed bound of second fold violated")

        when(sndFold >= p) {
          acc := sndFold - p 
        }.otherwise {
          acc := sndFold
        }

        // clear buffer after processing
        for (i <- 0 until 4) {
          blockBuf(i) := 0.U.asTypeOf(new StreamWord)
        }

        when(blockBuf.map(_.last).reduce(_ || _)) {
          // Transition to output state if any of the words in the block indicate that they are the last one
          state := State.Output
        }.otherwise {
          // go back to processing
          blockPending := false.B
          wordCounter := 0.U
        }
      }
    }
    is(State.Output) {
      // Keep loading s in case accumulation was too quick / done after one block
      when(io.keyLoad.fire && !sReady) {
        s(keyIndex) := io.keyLoad.bits

        when(keyIndex === 3.U) {
          sReady := true.B
        }.otherwise {
          keyIndex := keyIndex + 1.U
        }
      }

      when(sReady) {
        val s128 = Cat(s(3), s(2), s(1), s(0))
        io.tag.bits := (acc +& s128)(127, 0)
        io.tag.valid := true.B
        
        when(io.tag.fire) {
          // reset for next authentication
          acc := 0.U
          keyIndex := 0.U   
          wordCounter := 0.U 
          rReady := false.B
          sReady := false.B
          blockPending := false.B
          active := false.B

          // Transition back to initial state 
          state := State.Kickoff
        }
      }
    }
  }
}

object PolyMain extends App {
  println("Generating the poly1305 hardware")
  emitVerilog(new Poly(), Array("--target-dir", "generated"))
}