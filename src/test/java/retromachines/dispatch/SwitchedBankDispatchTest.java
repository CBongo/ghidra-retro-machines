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
package retromachines.dispatch;

import static org.junit.Assert.*;

import java.lang.reflect.Field;
import java.util.*;

import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.util.classfinder.ClassFileInfo;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;

import retromachines.apple2.AppleProgramLoader;
import retromachines.atari8.AtariProgramLoader;
import retromachines.banking.strategy.*;
import retromachines.descriptor.DescriptorHints;
import retromachines.support.AbstractBundledLanguageTest;

/**
 * A program in fixed memory that switches a window and dispatches through a jump table there
 * (bead grm-1.11.18), on the Apple II language card and on an Atari's RAM under the OS and
 * cartridge banks.
 */
public class SwitchedBankDispatchTest extends AbstractBundledLanguageTest {

	/** Entries $D110, $D120, $D130 (or the same offsets at another base), then zeros. */
	private static final int[] HANDLERS = { 0x110, 0x120, 0x130 };

	/** ASL A / TAX / LDA table,X / STA $80 / LDA table+1,X / STA $81 / JMP ($0080). */
	private static String dispatch(int table) {
		String lo = String.format("%02x %02x", table & 0xff, table >> 8);
		String hi = String.format("%02x %02x", (table + 1) & 0xff, (table + 1) >> 8);
		return " 0a aa bd " + lo + " 85 80 bd " + hi + " 85 81 6c 80 00";
	}

	/** Adds the strategies these machines use to the ones class search would find. */
	@SuppressWarnings("unchecked")
	private static void injectStrategies() throws Exception {
		Field searched = ClassSearcher.class.getDeclaredField("hasSearched");
		searched.setAccessible(true);
		Field mapField = ClassSearcher.class.getDeclaredField("extensionPointSuffixToInfoMap");
		mapField.setAccessible(true);
		var old = (Map<String, Set<ClassFileInfo>>) mapField.get(null);
		Map<String, Set<ClassFileInfo>> map = old == null ? new HashMap<>() : new HashMap<>(old);
		Set<ClassFileInfo> bucket =
			new HashSet<>(map.getOrDefault("BankSwitchStrategy", Set.of()));
		for (Class<?> c : List.of(MemoryLatchBankSwitchStrategy.class,
			RegisterWriteBankSwitchStrategy.class, SoftSwitchBankSwitchStrategy.class)) {
			if (bucket.stream().noneMatch(i -> i.name().equals(c.getName()))) {
				bucket.add(new ClassFileInfo("test", c.getName(), "BankSwitchStrategy", ""));
			}
		}
		map.put("BankSwitchStrategy", bucket);
		mapField.set(null, map);
		searched.set(null, true);
	}

	/**
	 * The targets of the dispatch {@code code} at $2000 ends with. {@code window} is a base block
	 * with no bytes and {@code bank} the overlay on it that holds the table and the handlers.
	 */
	private String targets(String loader, String map, String code, int base, int size, String window,
			String bank, int fixedMask, int initialState) throws Exception {
		injectStrategies();
		ProgramBuilder builder = newBuilder("Test", "6502:LE:16:nmos");
		ProgramDB program = builder.getProgram();
		uninitializedRam(builder, "ZP", "0x0", 0x200);
		builder.createMemory("PROGRAM", "0x2000", 0x100);
		uninitializedRam(builder, window, hex(base), size);
		builder.createOverlayMemory(bank, hex(base), size);
		StringBuilder table = new StringBuilder();
		for (int h : HANDLERS) {
			table.append(String.format("%02x %02x ", (base + h) & 0xff, (base + h) >> 8));
			builder.setBytes(bank + "::" + Integer.toHexString(base + h), "a9 01 60");
		}
		builder.setBytes(bank + "::" + Integer.toHexString(base + 0x100), table.toString().trim());
		inTx(program, "describe import", () -> {
			program.setExecutableFormat(loader);
			var info = program.getOptions(Program.PROGRAM_INFO);
			info.setString(DescriptorHints.MAP_PATH_PROPERTY, "machines/" + map + ".map");
			info.setString(DescriptorHints.FIXED_AFTER_INIT_MASK_PROPERTY, "" + fixedMask);
			info.setString(DescriptorHints.INITIAL_STATE_PROPERTY, "" + initialState);
		});
		builder.setBytes("0x2000", code);
		builder.disassemble("0x2000", code.trim().split(" ").length);
		inTx(program, "analyze", () -> new SplitDispatchTableAnalyzer().added(program,
			new AddressSet(builder.addr("0x2000"), builder.addr("0x20ff")), TaskMonitor.DUMMY,
			new MessageLog()));
		Set<String> found = new TreeSet<>();
		for (Reference r : program.getReferenceManager()
				.getReferencesFrom(builder.addr(hex(0x2000 + code.trim().split(" ").length - 3)))) {
			if (r.getReferenceType().isComputed()) {
				found.add(r.getToAddress().toString());
			}
		}
		return found.toString();
	}

	private String apple(String code) throws Exception {
		return targets(AppleProgramLoader.NAME, "apple2e", code + dispatch(0xd100), 0xd000, 0x1000,
			"ROM_D000", "LC2_MAIN", 0, 2);
	}

	private String atari(String code, int fixedMask) throws Exception {
		return targets(AtariProgramLoader.NAME, "atarixl", code + dispatch(0xd900), 0xd800, 0x2800,
			"OS_D800", "RAM_D800", fixedMask, 0xff);
	}

	@Test
	public void aTableInTheLanguageCardIsReadFromTheSwitchedInBank() throws Exception {
		assertEquals("[LC2_MAIN::d110, LC2_MAIN::d120, LC2_MAIN::d130]",
			apple("ad 83 c0 ad 83 c0"));
	}

	@Test
	public void noTableIsReadWhenTheCardIsOffOrItsBankIsNotCertain() throws Exception {
		assertEquals("reads ROM, which has no bytes", "[]", apple("ad 82 c0"));
		assertEquals("nothing switched", "[]", apple("ea"));
		assertEquals("ALTZP is written elsewhere: main or auxiliary card", "[]",
			apple("8d 09 c0 20 00 10 ad 83 c0 ad 83 c0"));
	}

	@Test
	public void aTableInRamUnderTheAtariOsIsRead() throws Exception {
		assertEquals("[RAM_D800::d910, RAM_D800::d920, RAM_D800::d930]",
			atari("a9 fe 8d 01 d3", 0));
		assertEquals("the OS stays in", "[]", atari("a9 ff 8d 01 d3", 0));
	}

	@Test
	public void aTableInACartridgeBankNeedsTheCartridgeToBeDeclaredPresent() throws Exception {
		// CART8 and CARTA are bits 8 and 9, CARTBANK bits 10-13
		String code = "a9 03 8d 00 d5" + dispatch(0x8100);
		assertEquals("[CART_BANK_3::8110, CART_BANK_3::8120, CART_BANK_3::8130]",
			targets(AtariProgramLoader.NAME, "atarixl-cart128", code, 0x8000, 0x2000,
				"CART_BANK_0", "CART_BANK_3", 0x300, 0x3ff));
		assertEquals("[]", targets(AtariProgramLoader.NAME, "atarixl-cart128", code, 0x8000,
			0x2000, "CART_BANK_0", "CART_BANK_3", 0, 0x3ff));
	}
}
