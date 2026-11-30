package chacha20_poly1305

import chisel3._
import chiseltest._
import org.scalatest.flatspec.AnyFlatSpec
import scala.sys.process._

class QuarterRoundTester extends AnyFlatSpec
    with ChiselScalatestTester {

  "QuarterRound" should "match the C Golden Model" in {


    // Execute C Golden Model
    val cOutput =
      Seq("./golden_model/quarterround_golden").!!

    // Read four expected values
    val expected = cOutput.trim.split("\\s+")
      .map(x => BigInt(x, 16))

    assert(expected.length == 4)

    println("\n C GOLDEN MODEL")

    expected.zipWithIndex.foreach { case (value, i) =>
      println(f"Output $i: 0x$value%08x")
    }

    // Test Chisel hardware
    test(new QuarterRound).withAnnotations(
      Seq(WriteVcdAnnotation)
    ) { dut =>

      // Poke RFC inputs
      dut.io.a_in.poke("h11111111".U)
      dut.io.b_in.poke("h01020304".U)
      dut.io.c_in.poke("h9b8d6f43".U)
      dut.io.d_in.poke("h01234567".U)

      // Peek hardware outputs
      val actual = Seq(
        dut.io.a_out.peek().litValue,
        dut.io.b_out.peek().litValue,
        dut.io.c_out.peek().litValue,
        dut.io.d_out.peek().litValue
      )

      val names = Seq("a", "b", "c", "d")

      println("\nCOMPARISON")

      // Compare C and Chisel
      for (i <- 0 until 4) {

        println(
          f"${names(i)}: C = 0x${expected(i)}%08x, " +
          f"Chisel = 0x${actual(i)}%08x"
        )

        assert(
          actual(i) == expected(i),
          s"Mismatch in output ${names(i)}"
        )
      }

      println("\nALL FOUR OUTPUTS MATCH!")
    }
  }
}
