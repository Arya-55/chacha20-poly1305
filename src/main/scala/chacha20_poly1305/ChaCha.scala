/*
 * Hardware Accelerator for ChaCha20 Encryption
 *
 * Author: Hannah Jasmin Heile
 * 
 */

package chacha20_poly1305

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
  b_4 := Cat(b_3(24, 0), b_3(31, 25))

  // outputs
  io.a_out := a_2
  io.b_out := b_4
  io.c_out := c_2
  io.d_out := d_4
}


class EncryptionBundle extends Bundle {
  val nonce = UInt(96.W)
  val counter = UInt(32.W)
}


sealed trait Latency
object Latency {
  case object Low extends Latency
  case object Medium extends Latency
  case object High extends Latency
}


// One ChaChaBlock can handle up to 64 Bytes of plaintext
class ChaChaBlock(latency: Latency = Latency.Medium) extends Module {
  val io = IO(new Bundle {
    val keyLoad = Flipped(Decoupled(UInt(32.W)))      // separate RoCC instruction later, needed once in the beginning
    val keyReset = Input(Bool())                      // separate RoCC instruction later, resets cryptographic state at any time 
    val encryptInput = Flipped(Decoupled(new EncryptionBundle)) // Runtime inputs       
    val keyStream = Decoupled(UInt(32.W))             // Outputs
    val busy = Output(Bool())
  })

  // Nothing-Up-My-Sleve constants (little endian byte order)
  val constants = VecInit(
    "h61707865".U(32.W),
    "h3320646e".U(32.W),
    "h79622d32".U(32.W),
    "h6b206574".U(32.W)
  )

  // Key-Management
  val key = RegInit(VecInit(Seq.fill(8)(0.U(32.W))))  // 256 bits
  val keyIndex = RegInit(0.U(3.W))                    // represent indices 0-7
  val keyLoadDone = RegInit(false.B)

  // Round-Management
  val roundCount = latency match {
    case Latency.Low => 10.U
    case Latency.Medium => 20.U
    case Latency.High => 80.U
  }
  val roundIndex = latency match {
    case Latency.Low => RegInit(0.U(4.W))
    case Latency.Medium => RegInit(0.U(5.W))
    case Latency.High => RegInit(0.U(7.W))
  }

  // Index for output streaming
  val outputIndex = RegInit(0.U(4.W))

  // Runtime ChaCha state and initial nonce and counter storage
  val chaChaState = Reg(Vec(16, UInt(32.W)))
  val nonceReg = RegInit(VecInit(Seq.fill(3)(0.U(32.W))))
  val counterReg = RegInit(0.U(32.W))

  // Generation of needed QuarterRound Modules
  val qrModules = latency match {
    case Latency.Low =>
      // All 4 column rounds in parallel followed directly by all 4 diagonal rounds in parallel
      Seq.fill(8)(Module(new QuarterRound))
    case Latency.Medium =>
      // 4 Quarter Round Modules in parallel to form one round
      Seq.fill(4)(Module(new QuarterRound))
    case Latency.High =>
      // 1 Quarter Round Module running all quarter rounds sequentially 
      Seq.fill(1)(Module(new QuarterRound))
  }
  // Initialising inputs of all QR modules
  qrModules.foreach { qr =>
    qr.io.a_in := 0.U
    qr.io.b_in := 0.U
    qr.io.c_in := 0.U
    qr.io.d_in := 0.U
  }

  // States of component
  object State extends ChiselEnum {
    val Init, Idle, Mix, Add, Output = Value
  }
  val state = RegInit(State.Init)

  // When no key is loaded and the component is in Init state, advertise io.keyLoad.ready, io.nonce.fire sets off key initilisation
  io.keyLoad.ready := (state === State.Init) && !keyLoadDone && !io.keyReset

  // When a key is loaded and the component is in Idle state, advertise readiness for nonce and counter
  io.encryptInput.ready := (state === State.Idle) && keyLoadDone && !io.keyReset  

  // Component states busy during active encryption
  io.busy := (state === State.Mix) ||
             (state === State.Add) ||
             (state === State.Output)

  // Initialising outputs of component
  io.keyStream.valid := false.B
  io.keyStream.bits := 0.U

  when(io.keyReset) {
    // Reset key management values and clear cryptographic state 
    // Return to Init state to enable reconfiguration at runtime
    keyIndex := 0.U
    keyLoadDone := false.B
    key := VecInit(Seq.fill(8)(0.U(32.W)))
    chaChaState := VecInit(Seq.fill(16)(0.U(32.W)))
    nonceReg := VecInit(Seq.fill(3)(0.U(32.W)))
    counterReg := 0.U
    roundIndex := 0.U
    outputIndex := 0.U
    state := State.Init
  }.otherwise {
    switch(state) {
      is(State.Init) {
        // Load the key and switch to Idle state, when done
        when(io.keyLoad.fire) {
          key(keyIndex) := io.keyLoad.bits

          when(keyIndex === 7.U) {
            keyLoadDone := true.B
            state := State.Idle
          }.otherwise {
            keyIndex := keyIndex + 1.U
          }
        }
        // TODO: What happens when key loading incomplete?
      }
      is(State.Idle) {
        // Wait for nonce input, upon input initialize values and change to Mix state
        roundIndex := 0.U
        outputIndex := 0.U

        when(io.encryptInput.fire) {
          // Loading nonce as state variable
          nonceReg(0) := io.encryptInput.bits.nonce(95,64)
          nonceReg(1) := io.encryptInput.bits.nonce(63,32)
          nonceReg(2) := io.encryptInput.bits.nonce(31,0)

          // Loading counter as state variable => Incrementing the counter correctly is handled externally!
          counterReg := io.encryptInput.bits.counter

          // Starting encryption with initialization of ChaCha state
          chaChaState := VecInit(
            constants.toSeq ++
            key.toSeq ++
            Seq(io.encryptInput.bits.counter) ++
            Seq(
              io.encryptInput.bits.nonce(95,64),
              io.encryptInput.bits.nonce(63,32),
              io.encryptInput.bits.nonce(31,0)
            )
          )

          // Switching to Mix state
          state := State.Mix
        }
      }
      is(State.Mix) {
        // Perform 20 Rounds of mixing, switch to Add state when all rounds done
        when(roundIndex === roundCount) {
          // Execution done -> Switch to Add state
          state := State.Add
        }.otherwise {
          roundIndex := roundIndex + 1.U
          latency match {
            case Latency.Low =>
              // Performing 10 double rounds, fully combinational => this might be unstable
              // column inputs from state
              // first col
              qrModules(0).io.a_in := chaChaState(0)
              qrModules(0).io.b_in := chaChaState(4)
              qrModules(0).io.c_in := chaChaState(8)
              qrModules(0).io.d_in := chaChaState(12)
              // second col
              qrModules(1).io.a_in := chaChaState(1)
              qrModules(1).io.b_in := chaChaState(5)
              qrModules(1).io.c_in := chaChaState(9)
              qrModules(1).io.d_in := chaChaState(13)
              // third col
              qrModules(2).io.a_in := chaChaState(2)
              qrModules(2).io.b_in := chaChaState(6)
              qrModules(2).io.c_in := chaChaState(10)
              qrModules(2).io.d_in := chaChaState(14)
              // fourth col
              qrModules(3).io.a_in := chaChaState(3)
              qrModules(3).io.b_in := chaChaState(7)
              qrModules(3).io.c_in := chaChaState(11)
              qrModules(3).io.d_in := chaChaState(15)

              // column outputs to diagonal inputs
              // first diagonal
              qrModules(4).io.a_in := qrModules(0).io.a_out
              qrModules(4).io.b_in := qrModules(1).io.b_out
              qrModules(4).io.c_in := qrModules(2).io.c_out
              qrModules(4).io.d_in := qrModules(3).io.d_out 
              // second diagonal
              qrModules(5).io.a_in := qrModules(1).io.a_out
              qrModules(5).io.b_in := qrModules(2).io.b_out
              qrModules(5).io.c_in := qrModules(3).io.c_out
              qrModules(5).io.d_in := qrModules(0).io.d_out
              // third diagonal
              qrModules(6).io.a_in := qrModules(2).io.a_out
              qrModules(6).io.b_in := qrModules(3).io.b_out
              qrModules(6).io.c_in := qrModules(0).io.c_out
              qrModules(6).io.d_in := qrModules(1).io.d_out
              // fourth diagonal
              qrModules(7).io.a_in := qrModules(3).io.a_out
              qrModules(7).io.b_in := qrModules(0).io.b_out
              qrModules(7).io.c_in := qrModules(1).io.c_out
              qrModules(7).io.d_in := qrModules(2).io.d_out              

              // diagonal outputs to state
              // first diagonal
              chaChaState(0) := qrModules(4).io.a_out
              chaChaState(5) := qrModules(4).io.b_out
              chaChaState(10) := qrModules(4).io.c_out
              chaChaState(15) := qrModules(4).io.d_out
              // second diagonal
              chaChaState(1) := qrModules(5).io.a_out
              chaChaState(6) := qrModules(5).io.b_out
              chaChaState(11) := qrModules(5).io.c_out
              chaChaState(12) := qrModules(5).io.d_out
              // third diagonal
              chaChaState(2) := qrModules(6).io.a_out
              chaChaState(7) := qrModules(6).io.b_out
              chaChaState(8) := qrModules(6).io.c_out
              chaChaState(13) := qrModules(6).io.d_out
              // fourth diagonal
              chaChaState(3) := qrModules(7).io.a_out
              chaChaState(4) := qrModules(7).io.b_out
              chaChaState(9) := qrModules(7).io.c_out
              chaChaState(14) := qrModules(7).io.d_out

            case Latency.Medium =>
              // Switching between column and diagonal rounds, 20 rounds in total
              when(roundIndex(0) === 0.U) {
                // Column mixing
                // first col
                qrModules(0).io.a_in := chaChaState(0)
                qrModules(0).io.b_in := chaChaState(4)
                qrModules(0).io.c_in := chaChaState(8)
                qrModules(0).io.d_in := chaChaState(12)
                chaChaState(0) := qrModules(0).io.a_out
                chaChaState(4) := qrModules(0).io.b_out
                chaChaState(8) := qrModules(0).io.c_out
                chaChaState(12) := qrModules(0).io.d_out
                // second col
                qrModules(1).io.a_in := chaChaState(1)
                qrModules(1).io.b_in := chaChaState(5)
                qrModules(1).io.c_in := chaChaState(9)
                qrModules(1).io.d_in := chaChaState(13)
                chaChaState(1) := qrModules(1).io.a_out
                chaChaState(5) := qrModules(1).io.b_out
                chaChaState(9) := qrModules(1).io.c_out
                chaChaState(13) := qrModules(1).io.d_out
                // third col
                qrModules(2).io.a_in := chaChaState(2)
                qrModules(2).io.b_in := chaChaState(6)
                qrModules(2).io.c_in := chaChaState(10)
                qrModules(2).io.d_in := chaChaState(14)
                chaChaState(2) := qrModules(2).io.a_out
                chaChaState(6) := qrModules(2).io.b_out
                chaChaState(10) := qrModules(2).io.c_out
                chaChaState(14) := qrModules(2).io.d_out
                // fourth col
                qrModules(3).io.a_in := chaChaState(3)
                qrModules(3).io.b_in := chaChaState(7)
                qrModules(3).io.c_in := chaChaState(11)
                qrModules(3).io.d_in := chaChaState(15)
                chaChaState(3) := qrModules(3).io.a_out
                chaChaState(7) := qrModules(3).io.b_out
                chaChaState(11) := qrModules(3).io.c_out
                chaChaState(15) := qrModules(3).io.d_out
              }.otherwise {
                // Diagonal mixing
                // first diagonal
                qrModules(0).io.a_in := chaChaState(0)
                qrModules(0).io.b_in := chaChaState(5)
                qrModules(0).io.c_in := chaChaState(10)
                qrModules(0).io.d_in := chaChaState(15)
                chaChaState(0) := qrModules(0).io.a_out
                chaChaState(5) := qrModules(0).io.b_out
                chaChaState(10) := qrModules(0).io.c_out
                chaChaState(15) := qrModules(0).io.d_out
                // second diagonal
                qrModules(1).io.a_in := chaChaState(1)
                qrModules(1).io.b_in := chaChaState(6)
                qrModules(1).io.c_in := chaChaState(11)
                qrModules(1).io.d_in := chaChaState(12)
                chaChaState(1) := qrModules(1).io.a_out
                chaChaState(6) := qrModules(1).io.b_out
                chaChaState(11) := qrModules(1).io.c_out
                chaChaState(12) := qrModules(1).io.d_out
                // third diagonal
                qrModules(2).io.a_in := chaChaState(2)
                qrModules(2).io.b_in := chaChaState(7)
                qrModules(2).io.c_in := chaChaState(8)
                qrModules(2).io.d_in := chaChaState(13)
                chaChaState(2) := qrModules(2).io.a_out
                chaChaState(7) := qrModules(2).io.b_out
                chaChaState(8) := qrModules(2).io.c_out
                chaChaState(13) := qrModules(2).io.d_out
                // fourth diagonal
                qrModules(3).io.a_in := chaChaState(3)
                qrModules(3).io.b_in := chaChaState(4)
                qrModules(3).io.c_in := chaChaState(9)
                qrModules(3).io.d_in := chaChaState(14)
                chaChaState(3) := qrModules(3).io.a_out
                chaChaState(4) := qrModules(3).io.b_out
                chaChaState(9) := qrModules(3).io.c_out
                chaChaState(14) := qrModules(3).io.d_out
              }

            case Latency.High =>
              // Performing one Quarter Round per clock cycle, 80 total
              val idx = roundIndex % 8.U

              switch(idx) {
                is (0.U) {
                  // first col
                  qrModules(0).io.a_in := chaChaState(0)
                  qrModules(0).io.b_in := chaChaState(4)
                  qrModules(0).io.c_in := chaChaState(8)
                  qrModules(0).io.d_in := chaChaState(12)
                  chaChaState(0) := qrModules(0).io.a_out
                  chaChaState(4) := qrModules(0).io.b_out
                  chaChaState(8) := qrModules(0).io.c_out
                  chaChaState(12) := qrModules(0).io.d_out
                }
                is (1.U) {
                  // second col
                  qrModules(0).io.a_in := chaChaState(1)
                  qrModules(0).io.b_in := chaChaState(5)
                  qrModules(0).io.c_in := chaChaState(9)
                  qrModules(0).io.d_in := chaChaState(13)
                  chaChaState(1) := qrModules(0).io.a_out
                  chaChaState(5) := qrModules(0).io.b_out
                  chaChaState(9) := qrModules(0).io.c_out
                  chaChaState(13) := qrModules(0).io.d_out
                }
                is (2.U) {
                  // third col
                  qrModules(0).io.a_in := chaChaState(2)
                  qrModules(0).io.b_in := chaChaState(6)
                  qrModules(0).io.c_in := chaChaState(10)
                  qrModules(0).io.d_in := chaChaState(14)
                  chaChaState(2) := qrModules(0).io.a_out
                  chaChaState(6) := qrModules(0).io.b_out
                  chaChaState(10) := qrModules(0).io.c_out
                  chaChaState(14) := qrModules(0).io.d_out
                }
                is (3.U) {
                  // fourth col
                  qrModules(0).io.a_in := chaChaState(3)
                  qrModules(0).io.b_in := chaChaState(7)
                  qrModules(0).io.c_in := chaChaState(11)
                  qrModules(0).io.d_in := chaChaState(15)
                  chaChaState(3) := qrModules(0).io.a_out
                  chaChaState(7) := qrModules(0).io.b_out
                  chaChaState(11) := qrModules(0).io.c_out
                  chaChaState(15) := qrModules(0).io.d_out
                }
                is (4.U) {
                  // first diagonal
                  qrModules(0).io.a_in := chaChaState(0)
                  qrModules(0).io.b_in := chaChaState(5)
                  qrModules(0).io.c_in := chaChaState(10)
                  qrModules(0).io.d_in := chaChaState(15)
                  chaChaState(0) := qrModules(0).io.a_out
                  chaChaState(5) := qrModules(0).io.b_out
                  chaChaState(10) := qrModules(0).io.c_out
                  chaChaState(15) := qrModules(0).io.d_out
                }
                is (5.U) {
                  // second diagonal
                  qrModules(0).io.a_in := chaChaState(1)
                  qrModules(0).io.b_in := chaChaState(6)
                  qrModules(0).io.c_in := chaChaState(11)
                  qrModules(0).io.d_in := chaChaState(12)
                  chaChaState(1) := qrModules(0).io.a_out
                  chaChaState(6) := qrModules(0).io.b_out
                  chaChaState(11) := qrModules(0).io.c_out
                  chaChaState(12) := qrModules(0).io.d_out
                }
                is (6.U) {
                  // third diagonal
                  qrModules(0).io.a_in := chaChaState(2)
                  qrModules(0).io.b_in := chaChaState(7)
                  qrModules(0).io.c_in := chaChaState(8)
                  qrModules(0).io.d_in := chaChaState(13)
                  chaChaState(2) := qrModules(0).io.a_out
                  chaChaState(7) := qrModules(0).io.b_out
                  chaChaState(8) := qrModules(0).io.c_out
                  chaChaState(13) := qrModules(0).io.d_out
                }
                is (7.U) {
                  // fourth diagonal
                  qrModules(0).io.a_in := chaChaState(3)
                  qrModules(0).io.b_in := chaChaState(4)
                  qrModules(0).io.c_in := chaChaState(9)
                  qrModules(0).io.d_in := chaChaState(14)
                  chaChaState(3) := qrModules(0).io.a_out
                  chaChaState(4) := qrModules(0).io.b_out
                  chaChaState(9) := qrModules(0).io.c_out
                  chaChaState(14) := qrModules(0).io.d_out
                }
              }
          } 
        }
      }
      is(State.Add) {
        // Add initial states to mixed state and switch to output state       
        for (i <- 0 until 4) {
          chaChaState(i) := constants(i) +% chaChaState(i)
        }

        for (i <- 0 until 8) {
          chaChaState(4 + i) := key(i) +% chaChaState(4 + i)
        }

        chaChaState(12) := counterReg +% chaChaState(12)

        for (i <- 0 until 3) {
          chaChaState(13 + i) := nonceReg(i) +% chaChaState(13 + i)
        }

        // Switch to Output state
        state := State.Output
      }
      is(State.Output) {
        // Stream out final ChaCha-keyStream via ready-valid handshakes
        io.keyStream.valid := true.B
        io.keyStream.bits := chaChaState(outputIndex)

        when(io.keyStream.fire) {
          when(outputIndex === 15.U) {
            state := State.Idle   
          }.otherwise {
            outputIndex := outputIndex + 1.U
          }
        }
      }
    }
  }
}


class ChaChaTop(blockNum: Int = 1, latency: Latency = Latency.Medium) extends Module {
  val io = IO(new Bundle {
    val keyLoad = Flipped(Decoupled(UInt(32.W)))                    // pass through to all ChaChaBlocks
    val keyReset = Input(Bool())
    val encryptInput = Flipped(Decoupled(new EncryptionBundle))     // Runtime inputs    
    val plaintext = Vec(blockNum, Flipped(Decoupled(UInt(32.W))))   // Stream through when chachaBlock is done mixing
    val ciphertext = Vec(blockNum, Decoupled(UInt(32.W)))
    val busy = Output(Bool())
  })

  require(blockNum > 0, "At least one ChaCha Block required")

  // generate as many chacha blocks as requested by the parameter, each with their own input and output
  val ccblocks = Seq.fill(blockNum)(Module(new ChaChaBlock(latency)))
  io.busy := ccblocks.map(_.io.busy).reduce(_ || _)                       // indicate busy if at least one block is busy

  // indicate ready if all blocks are ready
  val allKeyReady = ccblocks.map(_.io.keyLoad.ready).reduce(_ && _)
  io.keyLoad.ready := allKeyReady
  val allEncryptReady = ccblocks.map(_.io.encryptInput.ready).reduce(_ && _)
  io.encryptInput.ready := allEncryptReady 

  for (i <- 0 until blockNum) {
    // connect to the remainder of the key mechanism
    ccblocks(i).io.keyLoad.valid := io.keyLoad.valid && allKeyReady   // guard against blocks independently handshaking 
    ccblocks(i).io.keyLoad.bits := io.keyLoad.bits
    ccblocks(i).io.keyReset := io.keyReset

    // Assigning the handshakes for the shared inputs (nonce, counter)
    ccblocks(i).io.encryptInput.valid := io.encryptInput.valid  && allEncryptReady // guard against blocks independently handshaking
    ccblocks(i).io.encryptInput.bits.nonce := io.encryptInput.bits.nonce
    // automatically increment the counter for the included blocks 
    // -> RoCC instruction only gives first counter value
    ccblocks(i).io.encryptInput.bits.counter := io.encryptInput.bits.counter + i.U

    // default assigments
    io.plaintext(i).ready := false.B
    ccblocks(i).io.keyStream.ready := false.B
    io.ciphertext(i).valid := false.B
    io.ciphertext(i).bits := 0.U

    // Guard against accidental invalid state
    when(!io.keyReset) {
      // we can accept keyStream data when we have valid plaintext and our output is ready to take data 
      ccblocks(i).io.keyStream.ready := io.plaintext(i).valid && io.ciphertext(i).ready
      
      // our output is valid when our keystream is valid and our plaintext is valid
      io.ciphertext(i).valid := ccblocks(i).io.keyStream.valid && io.plaintext(i).valid

      // our plaintext input is ready when our keystream is valid and our output is ready
      io.plaintext(i).ready :=  ccblocks(i).io.keyStream.valid && io.ciphertext(i).ready

      io.ciphertext(i).bits := io.plaintext(i).bits ^ ccblocks(i).io.keyStream.bits
    }
  }
}


object QuarterRoundMain extends App {
  println("Generating the chacha20 quarter round hardware")
  emitVerilog(new QuarterRound(), Array("--target-dir", "generated"))
}

object ChaChaBlockMain extends App {
  println("Generating the chacha20 block hardware with default latency (medium)")
  emitVerilog(new ChaChaBlock(), Array("--target-dir", "generated"))
}

object ChaChaTopDefaultMain extends App {
  println("Generating the chacha20 TOP hardware with 1 medium latency block")
  emitVerilog(new ChaChaTop(), Array("--target-dir", "generated"))
}

object ChaChaTop2Main extends App {
  println("Generating the chacha20 TOP hardware with 2 high latency blocks")
  emitVerilog(new ChaChaTop(2, Latency.High), Array("--target-dir", "generated"))
}

object ChaCha5TopMain extends App {
  println("Generating the chacha20 TOP hardware with 5 low latency blocks")
  emitVerilog(new ChaChaTop(5, Latency.Low), Array("--target-dir", "generated"))
}