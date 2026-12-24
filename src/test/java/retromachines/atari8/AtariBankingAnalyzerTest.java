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
package retromachines.atari8;

import static org.junit.Assert.assertEquals;

import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.Test;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.util.classfinder.ClassFileInfo;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;

import retromachines.banking.strategy.RegisterWriteBankSwitchStrategy;
import retromachines.support.AbstractBundledLanguageTest;

/** {@link AtariBankingAnalyzer} on small binary load files. */
public class AtariBankingAnalyzerTest extends AbstractBundledLanguageTest {

	/** Seeds JUST the {@code BankSwitchStrategy} bucket; see BoardBankAnalyzerCacheProgramTest. */
	@SuppressWarnings("unchecked")
	private static void injectRegisterWriteStrategy() throws Exception {
		Field hasSearchedField = ClassSearcher.class.getDeclaredField("hasSearched");
		hasSearchedField.setAccessible(true);
		Field mapField = ClassSearcher.class.getDeclaredField("extensionPointSuffixToInfoMap");
		mapField.setAccessible(true);
		// Another test may already have seeded the bucket (with register-write only), so ADD to
		// whatever is there rather than returning early; a bucket from a real search already has it.
		Map<String, Set<ClassFileInfo>> old =
			(Map<String, Set<ClassFileInfo>>) mapField.get(null);
		Set<ClassFileInfo> bucket = new HashSet<>();
		if (old != null && old.get("BankSwitchStrategy") != null) {
			bucket.addAll(old.get("BankSwitchStrategy"));
		}
		String name = RegisterWriteBankSwitchStrategy.class.getName();
		if (bucket.stream().noneMatch(c -> c.name().equals(name))) {
			bucket.add(new ClassFileInfo("grm-11h7-test-injected", name, "BankSwitchStrategy", ""));
		}
		Map<String, Set<ClassFileInfo>> map = new HashMap<>();
		if (old != null) {
			map.putAll(old);
		}
		map.put("BankSwitchStrategy", bucket);
		mapField.set(null, map);
		hasSearchedField.set(null, true);
	}

	/**
	 * M.U.L.E. stores to $C000 to see whether RAM is there (grm-11h7). With the OS ROM on, nothing
	 * is: the store reaches no block, and that is not a fault to warn about.
	 */
	@Test
	public void aStoreUnderTheRomGetsNoReferenceAndNoWarning() throws Exception {
		injectRegisterWriteStrategy();
		byte[] file = { -1, -1, 0x00, 0x20, 0x0B, 0x20, // $2000-$200B
			(byte) 0x8D, 0x00, (byte) 0xC0, // STA $C000, OS ROM on
			(byte) 0xA9, (byte) 0xFE, (byte) 0x8D, 0x01, (byte) 0xD3, // LDA #$FE / STA $D301: off
			(byte) 0x8D, 0x00, (byte) 0xC0, 0x60, // STA $C000 / RTS
			(byte) 0xE0, 0x02, (byte) 0xE1, 0x02, 0x00, 0x20 };
		ProgramDB p = newBuilder("Test", "6502:LE:16:nmos").getProgram();
		MessageLog log = new MessageLog();
		Address start = p.getAddressFactory().getDefaultAddressSpace().getAddress(0x2000);
		inTxCommitOnSuccess(p, "load", () -> {
			new AtariProgramLoader().load(p,
				new ImporterSettings(new ByteArrayProvider("t.xex", file), "t.xex", null, null, false,
					null, List.of(), new Object(), new MessageLog(), TaskMonitor.DUMMY));
			p.setExecutableFormat(AtariProgramLoader.NAME);
			new DisassembleCommand(start, null, true).applyTo(p);
			new AtariBankingAnalyzer().added(p, new AddressSet(start, start.add(11)),
				TaskMonitor.DUMMY, log);
		});
		assertEquals("", log.toString());
		assertEquals("[c000]", storeTargets(p, start));
		assertEquals("[RAM_C000::c000]", storeTargets(p, start.add(8)));
	}

	private static String storeTargets(Program p, Address from) {
		return Arrays.stream(p.getReferenceManager().getReferencesFrom(from))
				.map(r -> r.getToAddress().toString())
				.toList()
				.toString();
	}
}
