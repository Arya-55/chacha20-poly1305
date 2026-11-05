/*
 * Hardware Accelerator for ChaCha20 Encryption
 *
 * Author: Hannah Jasmin Heile
 * 
 */

package empty

import chisel3._
// import chisel3.util._

class ChaCha extends Module {
  val io = IO(new Bundle {
    val a = Input(UInt(8.W))
    val b = Input(UInt(8.W))
    val c = Output(UInt(8.W))
  })

  val reg = RegInit(0.U(8.W))
  reg := io.a + io.b

  io.c := reg
}

object ChaChaMain extends App {
  println("Generating the chacha20 hardware")
  emitVerilog(new ChaCha(), Array("--target-dir", "generated"))
}