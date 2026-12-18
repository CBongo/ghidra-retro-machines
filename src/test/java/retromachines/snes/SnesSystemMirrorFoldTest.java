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
package retromachines.snes;

import static org.junit.Assert.assertEquals;

import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

import retromachines.support.AbstractProgramTest;
import retromachines.w65816.W65816AbsLongRefAnalyzer;
/**
 * grm-9nxj.41.9: {@link SnesRomLoader#foldSystemMirror} sends a reference into a mirrored system
 * bank ($01-$3F, $81-$BF, offset below $8000) that the loader did not materialize to bank $00 /
 * $80, and leaves everything else (mapped, offset >= $8000, other banks, non-SNES) alone.
 */
public class SnesSystemMirrorFoldTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		builder.createMemory("LOWRAM_00", "0x000000", 0x2000);
		builder.createMemory("LOWRAM_80", "0x800000", 0x2000);
		builder.createMemory("MAPPED_03", "0x030000", 0x1000);
		builder.createMemory("ROM", "0x008000", 0x8000);
		program = builder.getProgram();
	}

	private void snes(boolean on) {
		inTx(program, "format", () -> program.setExecutableFormat(on ? SnesRomLoader.NAME : "x"));
	}

	private void assertFold(long from, long expect) {
		assertEquals(addr(expect), SnesRomLoader.foldSystemMirror(program, addr(from)));
	}

	@Test
	public void foldsLowBanksToBank00() {
		snes(true);
		assertFold(0x020123, 0x000123);
		assertFold(0x3f1fff, 0x001fff);
	}

	@Test
	public void foldsHighBanksToBank80() {
		snes(true);
		assertFold(0x810123, 0x800123);
		assertFold(0xbf0000, 0x800000);
	}

	@Test
	public void mappedAddressIsNotFolded() {
		snes(true);
		assertFold(0x030100, 0x030100);
	}

	@Test
	public void offsetAtOrAbove8000IsNotFolded() {
		snes(true);
		assertFold(0x028000, 0x028000);
	}

	@Test
	public void foldTargetMustBeMapped() {
		snes(true);
		// $0000-$1FFF only: $2123 in bank 00 is not in memory here
		assertFold(0x022123, 0x022123);
	}

	@Test
	public void otherBanksAreUntouched() {
		snes(true);
		assertFold(0x7e0123, 0x7e0123);
		assertFold(0x400123, 0x400123);
		assertFold(0xc00123, 0xc00123);
	}

	@Test
	public void nonSnesProgramIsUntouched() {
		snes(false);
		assertFold(0x020123, 0x020123);
	}

	/** The absolute-long reference analyzer uses the helper: LDA $02:0123. */
	@Test
	public void absoluteLongOperandReferencesTheFoldedAddress() throws Exception {
		snes(true);
		put("0x8000", "af 23 01 02"); // LDA $020123
		Instruction in = disassemble("0x8000");
		inTx(program, "ref", () -> W65816AbsLongRefAnalyzer.reference(program, in));
		Reference[] refs = in.getReferencesFrom();
		assertEquals(1, refs.length);
		assertEquals(addr(0x000123), refs[0].getToAddress());
	}

	private Instruction disassemble(String at) throws Exception {
		builder.disassemble(at, 4, true);
		return instructionAt(at);
	}
}
