/*
 * Hardware Accelerator for Poly1305 Message Authentication Code (MAC)
 *
 * Author: TBD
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

class Poly extends Module {
  val io = IO(new Bundle {
    val keyLoad = Flipped(Decoupled(UInt(32.W)))              // one-time key
    val messageStream = Flipped(Decoupled(new StreamWord))    // Stream in from chachaBlock, 4 cycles to build one 16 B block
    val tag = Decoupled(UInt(128.W))
    val busy = Output(Bool())
  })

  io.busy := false.B
  io.tag.valid := false.B
  io.tag.bits := 0.U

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
  val wordCounter = RegInit(0.U(2.W))                                         // represent indices 0-3
  val blockReady = RegInit(false.B)                                           // kicks of calcualtion

  // we are ready to take in data as long as the bockBuf is not full
  io.messageStream.ready := wordCounter < 3.U

  // the block is ready to process when the buffer is full
  blockReady := wordCounter === 3.U

  // Calculation Management
  val acc = RegInit(0.U(130.W))               // mod (2 ^ 130) - 5
  val p = ((BigInt(1) << 130) - 5).U(130.W)   // predefined prime       // We might not need that with the modulo folding

  switch(state) {
    is(State.Kickoff) {
      // reset for next authentication
      acc := 0.U
      keyIndex := 0.U                       

      // Load and clamp r
      when(io.keyLoad.fire && !rReady) {
        // r(keyIndex) := io.keyLoad.bits

        when(keyIndex === 0.U) {
          r(keyIndex) := io.keyLoad.bits & "h0fffffff".U
        }.otherwise {
          r(keyIndex) := io.keyLoad.bits & "h0ffffffc".U
        }

        when(keyIndex === 3.U) {
          rReady := true.B
        }.otherwise {
          keyIndex := keyIndex + 1.U
        }
      }

      // Load first block
      when(io.messageStream.fire && !blockReady) {
        wordCounter := wordCounter + 1.U
        
        // Shift register [io.messageStream -> buf(3) -> buf(2) -> buf(1) -> buf(0)]
        blockBuf(3) := io.messageStream.bits
        blockBuf(2) := blockBuf(3)
        blockBuf(1) := blockBuf(2)
        blockBuf(0) := blockBuf(1)
        // Problem: I still need the shift register when it does not fire when i have a last block that is smaller than 128 bits
        // It still needs to be shifted to the last position for calculation 
        // => maybe i need to move this outside of the state management?
      }

      // Start accumulation as soon as r is present and the first block is fully loaded
      when(rReady && blockReady) {
        keyIndex := 0.U
        state := State.Accumulate
      }

    }
    is(State.Accumulate) {
      io.busy := true.B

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
      when(io.messageStream.fire && !blockReady) {
        wordCounter := wordCounter + 1.U
        
        // Shift register [io.messageStream -> buf(3) -> buf(2) -> buf(1) -> buf(0)]
        blockBuf(3) := io.messageStream.bits
        blockBuf(2) := blockBuf(3)
        blockBuf(1) := blockBuf(2)
        blockBuf(0) := blockBuf(1)
        // Problem: I still need the shift register when it does not fire when i have a last block that is smaller than 128 bits
        // It still needs to be shifted to the last position for calculation 
        // => maybe i need to move this outside of the state management?
      }

      // Processing blocks
      when(blockReady) {
        // copy r to be a 128 bit number
        val r128 = Cat(r(3), r(2), r(1), r(0))

        // build 129 bit number for poly block
        var blockExpr: UInt = 0.U(129.W)
        val totalValidBytes = blockBuf.map(_.validBytes.pad(5)).reduce(_ + _)
        for (i <- 0 until 4) {
          val validBytes = blockBuf(i).validBytes

          // making sure that we only see valid values here
          assert(validBytes <= 4.U, "Number of validBytes may not exceed 4.")

          val validByteMask = (1.U(33.W) << validBytes * 8.U) - 1.U   // all ones in the positions of the validBytes
          val data = blockBuf(i).data & validByteMask                 // ensuring we only work with the valid data
          blockExpr = blockExpr | (data.pad(129) << (i*32).U)         // putting it into the correct position in the block
        }

        // Setting the 1-bit after the last valid byte
        blockExpr = blockExpr | (1.U(129.W) << (totalValidBytes * 8.U)) 

        val block = Wire(UInt(129.W))
        block := blockExpr

        val newVal = r128 * (acc +& block)   // carry - aware addition

        // TODO: Modulo operation via folding

        when(blockBuf.map(_.last).reduce(_ || _)) {
          // Transition to output state if any of the words in the block indicate that they are the last one
          state := State.Output
        }.otherwise {
          // go back to processing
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
        state := State.Kickoff
      }
    }
  }
}

object PolyMain extends App {
  println("Generating the poly1305 hardware")
  emitVerilog(new Poly(), Array("--target-dir", "generated"))
}