
package chacha20_poly1305

import chisel3._
import chiseltest._
import org.scalatest.flatspec.AnyFlatSpec

import scala.io.Source
import java.io.File
import java.io.PrintWriter

class PolyTester extends AnyFlatSpec
    with ChiselScalatestTester {

  // One 32-bit message word
  case class MessageWord(
    data: BigInt,
    validBytes: Int,
    last: Boolean
  )

  // One complete test case
  case class TestCase(
    id: String,
    key: String,
    messageLength: Int,
    words: Seq[MessageWord]
  )
  // Read input test cases
  def readTestCases(): Seq[TestCase] = {

    val source = Source.fromFile(
      "test_vectors/poly1305_test_inputs.txt"
    )

    try {

      val content = source.mkString
      val sections = content.split("={10,}")

      sections.filter(_.trim.nonEmpty).map { section =>

        val lines = section.linesIterator
          .map(_.trim)
          .toSeq

        val id = lines.find(_.startsWith("Test ID:"))
          .get.stripPrefix("Test ID:").trim

        val key = lines.find(_.startsWith("Key:"))
          .get.stripPrefix("Key:").trim

        val messageLength =
          lines.find(_.startsWith("Message Length:"))
            .get.stripPrefix("Message Length:").trim.toInt

        val wordPattern =
          """Message Word \d+: ([0-9a-fA-F]+) Valid Bytes: (\d+) Last: (True|False)""".r

        val words = lines.collect {

          case wordPattern(data, validBytes, last) =>

            MessageWord(
              BigInt(data, 16),
              validBytes.toInt,
              last == "True"
            )
        }

        TestCase(
          id,
          key,
          messageLength,
          words
        )
      }

    } finally {
      source.close()
    }
  }

  // Convert 256-bit key into eight little-endian
  //    32-bit words

  def keyToWords(key: String): Seq[BigInt] = {

    require(
      key.length == 64,
      "Poly1305 key must contain 32 bytes"
    )

    key.grouped(8).map { chunk =>

      val littleEndian = chunk
        .grouped(2)
        .toSeq
        .reverse
        .mkString

      BigInt(littleEndian, 16)

    }.toSeq
  }

  // Convert 128-bit hardware tag into the same
  //    little-endian byte order used by C

  def tagToHex(tag: BigInt): String = {

    (0 until 16).map { i =>

      val byte = (tag >> (8 * i)) & 0xff

      f"$byte%02x"

    }.mkString
  }

  // Send one key word using valid/ready handshake

  def sendKeyWord(
    dut: Poly,
    word: BigInt
  ): Unit = {

    dut.io.keyLoad.bits.poke(word.U)
    dut.io.keyLoad.valid.poke(true.B)

    var timeout = 0

    while (
      !dut.io.keyLoad.ready.peek().litToBoolean &&
      timeout < 1000
    ) {

      dut.clock.step()
      timeout += 1
    }

    assert(timeout < 1000, "Key loading timeout")

    dut.clock.step()

    dut.io.keyLoad.valid.poke(false.B)
  }

  // Send one message word using valid/ready


  def sendMessageWord(
    dut: Poly,
    word: MessageWord
  ): Unit = {

    dut.io.messageStream.bits.data.poke(
      word.data.U
    )

    dut.io.messageStream.bits.validBytes.poke(
      word.validBytes.U
    )

    dut.io.messageStream.bits.last.poke(
      word.last.B
    )

    dut.io.messageStream.valid.poke(true.B)

    var timeout = 0

    while (
      !dut.io.messageStream.ready.peek().litToBoolean &&
      timeout < 10000
    ) {

      dut.clock.step()
      timeout += 1
    }

    assert(
      timeout < 10000,
      "Message loading timeout"
    )

    dut.clock.step()

    dut.io.messageStream.valid.poke(false.B)
  }

 
  // Main Poly1305 test
  

  "Poly" should "process all generated test cases" in {

    val testCases = readTestCases()

    assert(
      testCases.length == 13,
      s"Expected 13 test cases, found ${testCases.length}"
    )

    val outputFile = new File(
      "test_results/poly1305_hardware_results.txt"
    )

    outputFile.getParentFile.mkdirs()

    val writer = new PrintWriter(outputFile)

    try {

      println(
        s"\nTotal test cases: ${testCases.length}"
      )

      test(new Poly).withAnnotations(
        Seq(WriteVcdAnnotation)
      ) { dut =>

        // Initial signal values
        dut.io.keyLoad.valid.poke(false.B)
        dut.io.messageStream.valid.poke(false.B)
        dut.io.tag.ready.poke(true.B)

        // Run every test case

        for (testCase <- testCases) {

          println(
            s"\nRunning test: ${testCase.id}"
          )

          // Reset hardware before each test
          dut.io.keyLoad.valid.poke(false.B)
          dut.io.messageStream.valid.poke(false.B)

          dut.reset.poke(true.B)
          dut.clock.step(2)

          dut.reset.poke(false.B)
          dut.clock.step()

          // Convert key into 32-bit words

          val keyWords = keyToWords(testCase.key)

          assert(
            keyWords.length == 8,
            "Expected eight key words"
          )

          if (testCase.id == "rfc8439") {

            println("\n========== RFC KEY WORDS ==========")

            keyWords.zipWithIndex.foreach {
              case (word, i) =>
                println(
                  f"Word ${i + 1}: 0x$word%08x"
                )
            }

            println("===================================\n")
          }


          // Load eight key words

          for (word <- keyWords) {
            sendKeyWord(dut, word)
          }

          println("Key loaded successfully")

          // Validate message

          val totalBytes =
            testCase.words.map(_.validBytes).sum

          assert(
            totalBytes == testCase.messageLength,
            s"Message length mismatch: ${testCase.id}"
          )

          assert(
            testCase.words.nonEmpty,
            s"Empty messages are not supported: ${testCase.id}"
          )

          assert(
            testCase.words.last.last,
            "Final message word must have last=true"
          )

          // Send message words

          for (word <- testCase.words) {
            sendMessageWord(dut, word)
          }

          println(
            s"Message sent: ${testCase.messageLength} bytes"
          )

          // Wait for tag

          var timeout = 0

          while (
            !dut.io.tag.valid.peek().litToBoolean &&
            timeout < 10000
          ) {

            dut.clock.step()
            timeout += 1
          }

          assert(
            timeout < 10000,
            s"Tag generation timeout: ${testCase.id}"
          )

          // Read hardware tag

          val hardwareTag =
            dut.io.tag.bits.peek().litValue

          // Convert numeric UInt to little-endian hex
          val tagHex = tagToHex(hardwareTag)

          println(
            s"Hardware tag: $tagHex"
          )

          // Save hardware result

          writer.println(
            s"Test ID: ${testCase.id}"
          )

          writer.println(
            s"TAG: $tagHex"
          )

          writer.println()

          // Complete tag handshake
          dut.clock.step()

          println(
            s"Completed: ${testCase.id}"
          )
        }
      }

      println(
        "\nAll Poly1305 test cases completed."
      )

    } finally {

      writer.close()
    }

    println(
      s"\nHardware results saved to: ${outputFile.getPath}"
    )
  }
}
