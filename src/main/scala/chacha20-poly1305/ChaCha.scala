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



class ChaCha extends Module {
  val io = IO(new Bundle {
    val a = Input(UInt(32.W))
    val b = Input(UInt(32.W))
    val c = Output(UInt(32.W))
  })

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