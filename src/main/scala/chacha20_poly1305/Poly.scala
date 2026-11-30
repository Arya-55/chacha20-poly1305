/*
 * Hardware Accelerator for Poly1305 Message Authentication Code (MAC)
 *
 * Author: TBD
 * 
 */

package chacha20_poly1305

import chisel3._
// import chisel3.util._

class Poly extends Module {
  val io = IO(new Bundle {
    val a = Input(UInt(8.W))
    val b = Input(UInt(8.W))
    val c = Output(UInt(8.W))
  })

  val reg = RegInit(0.U(8.W))
  reg := io.a + io.b

  io.c := reg
}

object PolyMain extends App {
  println("Generating the poly1305 hardware")
  emitVerilog(new Poly(), Array("--target-dir", "generated"))
}