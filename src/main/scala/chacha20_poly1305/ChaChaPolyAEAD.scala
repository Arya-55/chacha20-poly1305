/*
 * Hardware Accelerator for the ChaCha20-Poly1305 AEAD-Construction
 *
 * Author: TBD
 * 
 */

package chacha20_poly1305

// IMPORTANT DESIGN TODO: 
// The RoCC-Integration needs to make sure that is doesn't stream in more than 64 B per ChaChaBlock (16 handshakes with 32 bit)
// and that it deasserts plaintext.valid as soon as all data has been transmitted => this way you can encrypt less than 64 B as well
// The RoCC custom instructions must be designed in a way that ensures that the counter is used correctly with the automatic internal increment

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