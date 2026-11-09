/*
 * Hardware Accelerator for ChaCha20 Encryption
 *
 * Author: Hannah Jasmin Heile
 * 
 */

package empty

import chisel3._
import chisel3.util._

class QuarterRound extends Module {
  val io = IO(new Bundle {
    val a_in = Input(UInt(32.W))
    val b_in = Input(UInt(32.W))
    val c_in = Input(UInt(32.W))
    val d_in = Input(UInt(32.W))
    val a_out = Output(UInt(32.W))
    val b_out = Output(UInt(32.W))
    val c_out = Output(UInt(32.W))
    val d_out = Output(UInt(32.W))
  })

  // internal wire structure
  val a_1 = Wire(UInt(32.W))
  val a_2 = Wire(UInt(32.W))
  val b_1 = Wire(UInt(32.W))
  val b_2 = Wire(UInt(32.W))
  val b_3 = Wire(UInt(32.W))
  val b_4 = Wire(UInt(32.W))
  val c_1 = Wire(UInt(32.W))
  val c_2 = Wire(UInt(32.W))
  val d_1 = Wire(UInt(32.W))
  val d_2 = Wire(UInt(32.W))
  val d_3 = Wire(UInt(32.W))
  val d_4 = Wire(UInt(32.W))

  // a += b; d ^= a; d <<<= 16;
  a_1 := io.a_in +% io.b_in
  d_1 := io.d_in ^ a_1
  d_2 := Cat(d_1(15, 0), d_1(31, 16))
  
  // c += d; b ^= c; b <<<= 12;
  c_1 := io.c_in +% d_2
  b_1 := io.b_in ^ c_1
  b_2 := Cat(b_1(19, 0), b_1(31, 20))
  
  // a += b; d ^= a; d <<<=  8;
  a_2 := a_1 +% b_2
  d_3 := d_2 ^ a_2
  d_4 := Cat(d_3(23, 0), d_3(31, 24))
    
  // c += d; b ^= c; b <<<=  7;
  c_2 := c_1 +% d_4
  b_3 := b_2 ^ c_2
  b_4 := Cat(d_3(24, 0), d_3(31, 25))

  // outputs
  io.a_out := a_2
  io.b_out := b_4
  io.c_out := c_2
  io.d_out := d_4
}


// One ChaChaBlock can handle up to 64 Bytes of plaintext
class ChaChaBlock(block_num: Int) extends Module {
  val io = IO(new Bundle {
    val keyLoad = Flipped(Decoupled(UInt(32.W)))  // separate RoCC instruction later, needed once in the beginning
    val keyReset = Input(Bool)                    // separate RoCC instruction later
    val nonce = Input(UInt(96.W))
    //val counter = Input(UInt(32.W))
    // TODO: Define how to handle 64 Byte output
    val keystream = Decoupled(UInt(32.W))
  })

  // Loading Nonce and Counter into Registers
  val nonce = Reg(Vec(3, UInt(32.W)))
  nonce(0) := io.nonce(95,64)
  nonce(1) := io.nonce(63,32)
  nonce(2) := io.nonce(31,0)
  val counter = Reg(UInt(32.W))
  counter := block_num.U                          // hardcoded upon block creation

  // Structure to load the key
  val key = Reg(Vec(8, UInt(32.W)))
  val keyIndex = RegInit(0.U(3.W))  // represent indices 0-7
  val keyLoadDone = RegInit(false.B)

  when(io.keyReset) {
    // Reset values to enable key reconfiguration at runtime
    keyIndex := 0.U
    keyLoadDone := false.B
  } otherwise {
    io.keyLoad.ready := !keyLoadDone

    when(io.keyLoad.fire) {               // ready && valid
      key(keyIndex) := io.keyLoad.bits    // save current value at input

      when(keyIndex === 7.U) {
        keyLoadDone := true.B
      } otherwise {
        keyIndex := keyIndex + 1.U
      }
    }
  }

  val chaChaState = Reg(Vec(16, UInt(32.W)))


  // TODO: Configurable with regard to counter value => hardcoded value, same as the 4 nothing up my sleeve numbers
  // TODO: Configurable with regard to parallelism
  // TODO: Implement Key Load in 64-bit (32? Little Endian?) chunks together with load enable mode (one instruction), 
  //       ready-valid-handshake, only ready when enable signal?
  // TODO: keystream output with ready-valid-handshakes?
  // TODO: How do I ensure that each Blocks runs after each other , backpressure only works if you can assign ready and valid accodringly

}



class ChaCha(block_count: Int) extends Module {
  val io = IO(new Bundle {
    val keyLoad = Flipped(Decoupled(UInt(32.W)))  // pass through to all generated ChaChaBlocks
    val keyReset = Input(Bool)                    // pass through to all generated ChaChaBlocks
    val a = Input(UInt(32.W))
    val b = Input(UInt(32.W))
    val c = Output(UInt(32.W))
  })

  // TODO: Configurable with regard to how many ChaChaBlocks you wanna use => Defines Counter Values
  // TODO: Configurable with regard to parallelism

  // block_num starts with 1, since 0 is reserved for the Poly1305 One-Time-Key


  val reg = RegInit(0.U(8.W))
  reg := io.a + io.b

  io.c := reg
}

object QuarterRoundMain extends App {
  println("Generating the chacha20 quarter round hardware")
  emitVerilog(new QuarterRound(), Array("--target-dir", "generated"))
}

object ChaChaMain extends App {
  println("Generating the chacha20 hardware")
  emitVerilog(new ChaCha(), Array("--target-dir", "generated"))
}