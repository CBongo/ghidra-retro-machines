/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package retromachines.flow;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.util.task.TaskMonitor;

import retromachines.data.TerminatedAppleStringDataType;
import retromachines.data.TerminatedPetsciiShiftedStringDataType;
import retromachines.data.TerminatedPetsciiStringDataType;

import retromachines.support.AbstractBundledLanguageTest;
/**
 * Coverage for grm-1.10.34: {@code JSR T / text / $00 / code} where T is not in the image.
 * The callee ($0821 here, as in Ultima IV) has no memory block.
 */
public class InlineStringCallAnalyzerTest extends AbstractBundledLanguageTest {

	private ProgramBuilder builder;

	private Address addr(long offset) {
		return builder.addr(String.format("0x%x", offset));
	}

	/** A program with code at $4000 and nothing mapped at the callee $0821. */
	private ProgramDB program(String bytes) throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		uninitializedRam(builder, "ZP", "0x0", 0x100);
		builder.createMemory(".text", "0x4000", 0x100);
		builder.setBytes("0x4000", bytes, false);
		return builder.getProgram();
	}

	private Instruction instrAt(ProgramDB program, long offset) {
		return program.getListing().getInstructionAt(addr(offset));
	}

	private void run(ProgramDB program, long from, long to) throws Exception {
		run(program, from, to, InlineStringCallAnalyzer.Profile.APPLE);
	}

	private void run(ProgramDB program, long from, long to, InlineStringCallAnalyzer.Profile profile)
			throws Exception {
		InlineStringCallAnalyzer analyzer = new InlineStringCallAnalyzer();
		inTx(program, "analyze", () -> analyzer.analyze(program,
			new AddressSet(addr(from), addr(to)), profile, TaskMonitor.DUMMY));
	}

	private static final InlineStringCallAnalyzer.Profile PETSCII =
		InlineStringCallAnalyzer.Profile.petscii(false);
	private static final InlineStringCallAnalyzer.Profile PETSCII_SHIFTED =
		InlineStringCallAnalyzer.Profile.petscii(true);

	/** JSR $0821 / "OPEN-" high-bit / 0 / LDA #1 / RTS. */
	private static final String HIGH =
		"20 21 08 cf d0 c5 ce ad 00 a9 01 60";

	@Test
	public void resumesPastHighBitTextAndTypesIt() throws Exception {
		ProgramDB program = program(HIGH);
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002);
		assertEquals(addr(0x4009), instrAt(program, 0x4000).getFallThrough());
		Data text = program.getListing().getDefinedDataAt(addr(0x4003));
		assertNotNull(text);
		assertEquals(6, text.getLength());
		assertTrue(text.getDataType() instanceof TerminatedAppleStringDataType);
		assertNotNull("code resumes after the terminator", instrAt(program, 0x4009));
		assertNotNull(instrAt(program, 0x400b));
	}

	@Test
	public void resumesPastPlainAsciiText() throws Exception {
		// JSR $0821 / "FLIPPER" / 0 / LDA #1 / RTS, the false decode already in the listing
		ProgramDB program = program("20 21 08 46 4c 49 50 50 45 52 00 a9 01 60");
		builder.disassemble("0x4000", 3, false);
		builder.disassemble("0x4003", 6, false);
		run(program, 0x4000, 0x4002);
		assertEquals(addr(0x400b), instrAt(program, 0x4000).getFallThrough());
		Data text = program.getListing().getDefinedDataAt(addr(0x4003));
		assertNotNull(text);
		assertEquals(8, text.getLength());
		assertTrue(text.getDataType().getName().contains("String"));
		assertNotNull(instrAt(program, 0x400b));
	}

	@Test
	public void secondSiteAgreesAndResumesToo() throws Exception {
		ProgramDB program = program(
			"20 21 08 cf d0 c5 ce ad 00 20 21 08 c1 c2 00 60");
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002);
		assertNotNull(instrAt(program, 0x4009));
		run(program, 0x4009, 0x400b);
		assertEquals(addr(0x400f), instrAt(program, 0x4009).getFallThrough());
		assertNotNull(instrAt(program, 0x400f));
	}

	@Test
	public void unterminatedTextIsLeftAlone() throws Exception {
		ProgramDB program = program("20 21 08 cf d0 c5 ce ad a9 01 60");
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002);
		assertEquals(addr(0x4003), instrAt(program, 0x4000).getFallThrough());
		assertNull(program.getListing().getDefinedDataAt(addr(0x4003)));
	}

	@Test
	public void aSiteFollowedByRealCodeRejectsTheTarget() throws Exception {
		// the second JSR $0821 is followed by LDA #1 / RTS: the routine returns normally
		ProgramDB program = program(
			"20 21 08 cf d0 c5 ce ad 00 20 21 08 a9 01 60");
		builder.disassemble("0x4000", 3, false);
		builder.disassemble("0x4009", 3, false);
		run(program, 0x4000, 0x4002);
		assertEquals(addr(0x4003), instrAt(program, 0x4000).getFallThrough());
		assertEquals(addr(0x400c), instrAt(program, 0x4009).getFallThrough());
	}

	@Test
	public void textMustResumeAtADecodableInstruction() throws Exception {
		// $CF is an illegal opcode after the terminator
		ProgramDB program = program("20 21 08 cf d0 c5 ce ad 00 cf 60");
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002);
		assertEquals(addr(0x4003), instrAt(program, 0x4000).getFallThrough());
	}

	@Test
	public void aCalleeInMemoryIsNotTouched() throws Exception {
		ProgramDB program = program(HIGH);
		builder.createMemory(".lib", "0x0800", 0x100);
		builder.setBytes("0x0821", "60", false); // a plain RTS body
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002);
		assertEquals(addr(0x4003), instrAt(program, 0x4000).getFallThrough());
		assertNull(program.getListing().getDefinedDataAt(addr(0x4003)));
	}

	/** grm-1.10.35: Ultima IV's $1E text code inside high-bit text ($8D $1E "ZZ" $8D, and $8D $1E). */
	@Test
	public void controlBytesInsideHighBitTextAreText() throws Exception {
		ProgramDB program = program("20 21 08 8d 1e da da 8d 00 20 21 08 8d 1e 00 60");
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002);
		assertEquals(addr(0x4009), instrAt(program, 0x4000).getFallThrough());
		run(program, 0x4009, 0x400b);
		assertEquals(addr(0x400f), instrAt(program, 0x4009).getFallThrough());
		assertNotNull(instrAt(program, 0x400f));
	}

	@Test
	public void aControlByteCannotStartTheText() throws Exception {
		ProgramDB program = program("20 21 08 1e c1 c2 00 60");
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002);
		assertEquals(addr(0x4003), instrAt(program, 0x4000).getFallThrough());
	}

	@Test
	public void plainAsciiTextTakesNoControlBytes() throws Exception {
		ProgramDB program = program("20 21 08 41 1e 42 43 00 60");
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002);
		assertEquals(addr(0x4003), instrAt(program, 0x4000).getFallThrough());
	}

	@Test
	public void tooShortTextIsLeftAlone() throws Exception {
		ProgramDB program = program("20 21 08 c1 00 a9 01 60");
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002);
		assertEquals(addr(0x4003), instrAt(program, 0x4000).getFallThrough());
	}

	// ---- grm-lpjq: PETSCII profile (C64/C128/PET) ----

	/** JSR $0821 / CLR, white, "HELLO" / 0 / LDA #1 / RTS: control codes may lead. */
	@Test
	public void petsciiTextWithLeadingControlCodesResumesAndIsTyped() throws Exception {
		ProgramDB program = program("20 21 08 93 05 48 45 4c 4c 4f 00 a9 01 60");
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002, PETSCII);
		assertEquals(addr(0x400b), instrAt(program, 0x4000).getFallThrough());
		Data text = program.getListing().getDefinedDataAt(addr(0x4003));
		assertNotNull(text);
		assertEquals(8, text.getLength());
		assertTrue(text.getDataType() instanceof TerminatedPetsciiStringDataType);
		assertNotNull(instrAt(program, 0x400b));
	}

	/** RVS on / "OK" / RVS off / CR inside the run. */
	@Test
	public void petsciiControlCodesInsideTheRunAreText() throws Exception {
		ProgramDB program = program("20 21 08 12 4f 4b 92 0d 00 60");
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002, PETSCII);
		assertEquals(addr(0x4009), instrAt(program, 0x4000).getFallThrough());
	}

	/** Control codes alone read as well as opcode bytes ($99 STA abs,Y): not text. */
	@Test
	public void petsciiRunOfOnlyControlCodesIsLeftAlone() throws Exception {
		ProgramDB program = program("20 21 08 93 13 00 60");
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002, PETSCII);
		assertEquals(addr(0x4003), instrAt(program, 0x4000).getFallThrough());
	}

	/** $C1-$DA is uppercase only in the shifted variant, and that variant's type is laid. */
	@Test
	public void petsciiShiftedVariantAcceptsMirroredUppercase() throws Exception {
		String bytes = "20 21 08 c8 49 00 60"; // "Hi" in lowercase mode
		ProgramDB program = program(bytes);
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002, PETSCII);
		assertEquals("unshifted: $C8 is graphics, not text", addr(0x4003),
			instrAt(program, 0x4000).getFallThrough());

		program = program(bytes);
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002, PETSCII_SHIFTED);
		assertEquals(addr(0x4006), instrAt(program, 0x4000).getFallThrough());
		assertTrue(program.getListing().getDefinedDataAt(addr(0x4003))
				.getDataType() instanceof TerminatedPetsciiShiftedStringDataType);
	}

	/** High-bit Apple text is not PETSCII ($CF is outside both variants' printable ranges). */
	@Test
	public void appleHighBitTextIsNotPetscii() throws Exception {
		ProgramDB program = program(HIGH);
		builder.disassemble("0x4000", 3, false);
		run(program, 0x4000, 0x4002, PETSCII_SHIFTED);
		assertEquals(addr(0x4003), instrAt(program, 0x4000).getFallThrough());
	}

	/** Agreement still holds under PETSCII: a CHROUT-style site followed by code rejects T. */
	@Test
	public void petsciiASiteFollowedByRealCodeRejectsTheTarget() throws Exception {
		ProgramDB program = program("20 21 08 48 49 00 20 21 08 a9 01 60");
		builder.disassemble("0x4000", 3, false);
		builder.disassemble("0x4006", 3, false);
		run(program, 0x4000, 0x4002, PETSCII);
		assertEquals(addr(0x4003), instrAt(program, 0x4000).getFallThrough());
	}
}
