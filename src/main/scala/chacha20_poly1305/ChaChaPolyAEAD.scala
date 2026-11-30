/*
 * Hardware Accelerator for the ChaCha20-Poly1305 AEAD-Construction
 *
 * Author: TBD
 * 
 */

package chacha20_poly1305

import chisel3._
// import chisel3.util._

class ChaChaPolyAEAD extends Module {
  val io = IO(new Bundle {
    val a = Input(UInt(8.W))
    val b = Input(UInt(8.W))
    val c = Output(UInt(8.W))
  })

  val reg = RegInit(0.U(8.W))
  reg := io.a + io.b

  io.c := reg
}

object ChaChaPolyAEADMain extends App {
  println("Generating the chacha20-poly1305 hardware")
  emitVerilog(new ChaChaPolyAEAD(), Array("--target-dir", "generated"))
}