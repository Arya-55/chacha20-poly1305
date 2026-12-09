/*
 * Hardware Accelerator for Poly1305 Message Authentication Code (MAC)
 *
 * Author: TBD
 * 
 */

package chacha20_poly1305

import chisel3._
import chisel3.util._

class Poly extends Module {
  val io = IO(new Bundle {
    val keyLoad = Flipped(Decoupled(UInt(32.W)))            // one-time key   
    val messageStream = Flipped(Decoupled(UInt(32.W)))            // Stream in from chachaBlock, 4 cycles to build one 16B block
    val messageDone = Input(Bool())                           // to indicate that a deasserted message.valid is because EOD
    val tag = Decoupled(UInt(128.W))
    val busy = Output(Bool())
  })

  //val reg = RegInit(0.U(8.W))
  //reg := io.a + io.b

  io.busy := !io.messageDone
}

object PolyMain extends App {
  println("Generating the poly1305 hardware")
  emitVerilog(new Poly(), Array("--target-dir", "generated"))
}