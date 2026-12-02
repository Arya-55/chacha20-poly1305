
package chacha20_poly1305

import chisel3._
import chiseltest._
import org.scalatest.flatspec.AnyFlatSpec
import scala.io.Source
import java.io.File
import java.io.PrintWriter

object ChaChaTestUtils {

  val cases = {
    val s = Source.fromFile("test_vectors/chacha20_test_inputs.txt")
    try s.mkString.split("(?m)(?=^Test ID:)").filter(_.contains("Test ID:"))
    finally s.close()
  }

  def field(t: String, name: String): String =
    ("(?m)^" + name + ":\\s*(\\S+)").r
      .findFirstMatchIn(t).map(_.group(1))
      .getOrElse(throw new Exception("Missing " + name))

  def words(hex: String): Seq[BigInt] =
    hex.grouped(8).map(w =>
      BigInt(w.grouped(2).toSeq.reverse.mkString, 16)
    ).toSeq

  def latency(name: String): Latency = name match {
    case "Low"    => Latency.Low
    case "Medium" => Latency.Medium
    case "High"   => Latency.High
    case x        => throw new Exception("Unknown latency: " + x)
  }

  def bytes(word: BigInt): String =
    (0 until 4).map(i =>
      f"${((word >> (8 * i)) & 255).toInt}%02x"
    ).mkString

  def nonce(hex: String): BigInt =
    words(hex).foldLeft(BigInt(0))((a, b) => (a << 32) | b)

  def outputFile(name: String): PrintWriter = {
    val dir = new File("test_results")
    dir.mkdirs()
    new PrintWriter(new File(dir, name))
  }

  def loadKey(dut: ChaChaBlock, key: String): Unit = {
    for (w <- words(key)) {
      dut.io.keyLoad.bits.poke(w.U)
      dut.io.keyLoad.valid.poke(true.B)
      var wait = 0
      while (!dut.io.keyLoad.ready.peek().litToBoolean) {
        dut.clock.step()
        wait += 1
        require(wait < 1000, "Key loading timeout")
      }
      dut.clock.step()
      dut.io.keyLoad.valid.poke(false.B)
    }
  }

  def sendInput(dut: ChaChaBlock, n: BigInt, c: BigInt): Unit = {
    dut.io.encryptInput.bits.nonce.poke(n.U)
    dut.io.encryptInput.bits.counter.poke(c.U)
    dut.io.encryptInput.valid.poke(true.B)

    var wait = 0
    while (!dut.io.encryptInput.ready.peek().litToBoolean) {
      dut.clock.step()
      wait += 1
      require(wait < 1000, "Input timeout")
    }

    dut.clock.step()
    dut.io.encryptInput.valid.poke(false.B)
  }
}

// 1. CHACHABLOCK TESTBENCH - KEYSTREAM GENERATION

class ChaChaBlockTester extends AnyFlatSpec
    with ChiselScalatestTester {

  behavior of "ChaChaBlock"

  it should "generate and save keystreams" in {

    import ChaChaTestUtils._

    val writer = outputFile("chacha20_hardware_outputs.txt")

    try {
      cases.zipWithIndex.foreach { case (t, index) =>

        val id = field(t, "Test ID")
        val key = field(t, "Key")
        val n = nonce(field(t, "Nonce"))
        val counter = BigInt(field(t, "Counter"))
        val latName = field(t, "Latency")
        val blockNum = field(t, "Block Number").toInt

        println(s"[${index + 1}/${cases.length}] $id")

        writer.println(s"Test ID: $id")
        writer.println(s"Latency: $latName")
        writer.println(s"Block Number: $blockNum")

        test(new ChaChaBlock(latency(latName))) { dut =>

          dut.io.keyReset.poke(true.B)
          dut.io.keyLoad.valid.poke(false.B)
          dut.io.encryptInput.valid.poke(false.B)
          dut.io.keyStream.ready.poke(true.B)
          dut.clock.step()
          dut.io.keyReset.poke(false.B)

          loadKey(dut, key)

          for (b <- 0 until blockNum) {
            sendInput(dut, n, counter + b)

            val result = new StringBuilder
            var count = 0
            var wait = 0

            while (count < 16) {
              if (dut.io.keyStream.valid.peek().litToBoolean) {
                result.append(bytes(dut.io.keyStream.bits.peek().litValue))
                count += 1
              }

              dut.clock.step()
              wait += 1
              require(wait < 10000, "Keystream timeout")
            }

            require(result.length == 128)
            writer.println(s"Block ${b + 1} Counter: ${counter + b}")
            writer.println(s"Block ${b + 1} Keystream: $result")
          }
        }

        writer.println()
        writer.flush()
      }
    } finally {
      writer.close()
    }

    println("ChaChaBlock results saved.")
  }
}

// 2. CHACHATOP TESTBENCH - PLAINTEXT ENCRYPTION

class ChaChaTopTester extends AnyFlatSpec
    with ChiselScalatestTester {

  behavior of "ChaChaTop"

  it should "encrypt plaintext and save ciphertexts" in {

    import ChaChaTestUtils._

    val writer = outputFile("chacha20_top_outputs.txt")

    try {
      cases.zipWithIndex.foreach { case (t, index) =>

        val id = field(t, "Test ID")
        val key = field(t, "Key")
        val n = nonce(field(t, "Nonce"))
        val counter = BigInt(field(t, "Counter"))
        val latName = field(t, "Latency")
        val blockNum = field(t, "Block Number").toInt

        val plaintext = "(?m)^Plaintext Block \\d+:\\s*(\\S+)".r
          .findAllMatchIn(t).map(_.group(1)).toSeq

        require(plaintext.length == blockNum)

        val plainWords = plaintext.map(words)

        println(s"[${index + 1}/${cases.length}] $id")

        writer.println(s"Test ID: $id")
        writer.println(s"Latency: $latName")
        writer.println(s"Block Number: $blockNum")

        test(new ChaChaTop(blockNum, latency(latName))) { dut =>

          dut.io.keyReset.poke(true.B)
          dut.io.keyLoad.valid.poke(false.B)
          dut.io.encryptInput.valid.poke(false.B)

          for (i <- 0 until blockNum) {
            dut.io.plaintext(i).valid.poke(false.B)
            dut.io.ciphertext(i).ready.poke(true.B)
          }

          dut.clock.step()
          dut.io.keyReset.poke(false.B)

          // Load key into all parallel ChaChaBlock instances
          for (w <- words(key)) {
            dut.io.keyLoad.bits.poke(w.U)
            dut.io.keyLoad.valid.poke(true.B)

            var wait = 0
            while (!dut.io.keyLoad.ready.peek().litToBoolean) {
              dut.clock.step()
              wait += 1
              require(wait < 1000, "Key loading timeout")
            }

            dut.clock.step()
            dut.io.keyLoad.valid.poke(false.B)
          }

          // Send nonce and initial counter
          dut.io.encryptInput.bits.nonce.poke(n.U)
          dut.io.encryptInput.bits.counter.poke(counter.U)
          dut.io.encryptInput.valid.poke(true.B)

          var inputWait = 0
          while (!dut.io.encryptInput.ready.peek().litToBoolean) {
            dut.clock.step()
            inputWait += 1
            require(inputWait < 1000, "Input timeout")
          }

          dut.clock.step()
          dut.io.encryptInput.valid.poke(false.B)

          // Collect ciphertext from every lane
          val results = Array.fill(blockNum)(new StringBuilder)

          for (w <- 0 until 16) {

            val pending = Array.fill(blockNum)(true)

            for (i <- 0 until blockNum) {
              dut.io.plaintext(i).bits.poke(plainWords(i)(w).U)
              dut.io.plaintext(i).valid.poke(true.B)
            }

            var wait = 0

            while (pending.contains(true)) {

              for (i <- 0 until blockNum if pending(i)) {
                if (dut.io.plaintext(i).ready.peek().litToBoolean) {

                  require(dut.io.ciphertext(i).valid.peek().litToBoolean)

                  val word = dut.io.ciphertext(i).bits.peek().litValue
                  results(i).append(bytes(word))
                  pending(i) = false
                }
              }

              dut.clock.step()

              for (i <- 0 until blockNum if !pending(i)) {
                dut.io.plaintext(i).valid.poke(false.B)
              }

              wait += 1
              require(wait < 10000, "Ciphertext timeout")
            }
          }

          // Save complete ciphertext blocks
          for (i <- 0 until blockNum) {
            require(results(i).length == 128)
            writer.println(s"Block ${i + 1} Counter: ${counter + i}")
            writer.println(s"Block ${i + 1} Ciphertext: ${results(i)}")
          }
        }

        writer.println()
        writer.flush()
      }
    } finally {
      writer.close()
    }

    println("ChaChaTop results saved.")
  }
}
