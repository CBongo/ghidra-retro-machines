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
package retromachines.koei;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import java.io.ByteArrayInputStream;

import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;

/** The calls that start bytecode in the 6502 program of a Koei game (bead grm-m36q.29). */
public class KoeiRoutineAnalyzerTest extends AbstractProgramTest {

	private void analyze(byte[] file) throws Exception {
		builder = newBuilder("Game", "6502:LE:16:2a03");
		program = builder.getProgram();
		inTx(program, "image", () -> {
			FileBytes bytes = program.getMemory()
					.createFileBytes("game.nes", 0, file.length, new ByteArrayInputStream(file),
						TaskMonitor.DUMMY);
			program.getMemory()
					.createInitializedBlock("WC000", addr("0xc000"), bytes, 16 + 0x4000, 0x4000,
						false);
			program.getMemory()
					.createInitializedBlock("WA000_B1", addr("0xa000"), bytes, 16 + 0x2000, 0x2000,
						true);
			// a bank at an address for which its code is not made
			program.getMemory()
					.createInitializedBlock("WA000_B0", addr("0xa000"), bytes, 16, 0x2000, true);
			new KoeiRoutineAnalyzer().added(program, new AddressSet(program.getMemory()),
				TaskMonitor.DUMMY, new MessageLog());
		});
	}

	private Function at(String address) {
		return program.getFunctionManager()
				.getFunctionAt(program.getAddressFactory().getAddress(address));
	}

	@Test
	public void eachRoutineIsAFunctionOfItsCall() throws Exception {
		analyze(KoeiBytecodeProgramTest.image(new byte[KoeiBytecodeProgramTest.SIZE]));
		for (String a : new String[] { "c100", "WA000_B1::a100" }) {
			assertNotNull(a, at(a));
			assertEquals(a, 3, at(a).getBody().getNumAddresses());
			assertNull(a, program.getListing()
					.getInstructionAt(at(a).getEntryPoint())
					.getFallThrough());
		}
		assertNull("not followed to an end", at("WA000_B1::a200"));
		assertNull("made for 8000", at("WA000_B0::a000"));
		assertNotNull("the interpreter", at("e4d1"));
	}

	@Test
	public void theInterpreterCanBeInABank() throws Exception {
		byte[] file = KoeiBytecodeProgramTest.inABank();
		builder = newBuilder("Game", "6502:LE:16:2a03");
		program = builder.getProgram();
		inTx(program, "image", () -> {
			FileBytes bytes = program.getMemory()
					.createFileBytes("game.nes", 0, file.length, new ByteArrayInputStream(file),
						TaskMonitor.DUMMY);
			for (int bank = 0; bank < 2; bank++) {
				program.getMemory()
						.createInitializedBlock("W8000_B" + bank, addr("0x8000"), bytes,
							16 + bank * 0x4000, 0x4000, true);
			}
			new KoeiRoutineAnalyzer().added(program, new AddressSet(program.getMemory()),
				TaskMonitor.DUMMY, new MessageLog());
		});
		for (String a : new String[] { "W8000_B1::8000", "W8000_B1::b000" }) {
			assertNotNull(a, at(a));
			assertEquals(a, 3, at(a).getBody().getNumAddresses());
		}
		assertNotNull("the interpreter", at("W8000_B1::aa39"));
		assertNull("the interpreter is in the other bank", at("W8000_B0::8000"));
	}

	@Test
	public void anotherGameIsLeftAlone() throws Exception {
		byte[] file = KoeiBytecodeProgramTest.image(new byte[KoeiBytecodeProgramTest.SIZE]);
		file[16 + 0x4000 + 0x24d1] = 0;
		analyze(file);
		assertEquals(0, program.getFunctionManager().getFunctionCount());
	}
}
