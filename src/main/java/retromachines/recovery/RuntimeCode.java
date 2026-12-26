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
package retromachines.recovery;

import java.io.IOException;
import java.util.List;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;

import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorResources;
/**
 * Flows into memory the image does not fill (bead grm-9nxj.82): a jump or call whose target is
 * an uninitialized block, or a byte-mapped view of one. The disassembler refuses to decode
 * there and leaves a {@value #BAD_CATEGORY} Error bookmark. Whether that is a problem depends on
 * the machine, not on RAM versus ROM: a C64 program loaded into RAM is in the image and decodes
 * normally. The question is whether code the image does not hold can run at all.
 *
 * <ul>
 * <li>On an NES all code must come from the cartridge, so such a flow is evidence against the
 * disassembly (cf. grm-2zlg) and the Error stays. This is the default.</li>
 * <li>A machine whose software routinely places code at run time (SNES and SA-1 interrupt
 * trampolines and routines copied to work RAM, C64 code loaded from disk) declares
 * {@code system.runtime_code: expected} in its descriptor. There the Error becomes an
 * {@value #CATEGORY} Analysis bookmark naming the target, at every such flow.</li>
 * </ul>
 *
 * This is its own axis, not the well-behaved/tricky analysis posture (grm-8v6y): SNES games are
 * well behaved and still copy code into RAM.
 */
public final class RuntimeCode {

	/** The descriptor key, under {@code system:}. */
	static final String KEY = "runtime_code";
	/** Its value for machines whose software places code at run time. */
	static final String EXPECTED = "expected";
	/** Bookmark category of the note that replaces the Error. */
	public static final String CATEGORY = "Runtime Code";
	/** The disassembler's bookmark category for a refused flow target. */
	public static final String BAD_CATEGORY = "Bad Instruction";
	/** The disassembler's refusals of a flow target with no image bytes. */
	public static final List<String> REFUSALS = List.of(
		"Disassembly not permitted within mapped memory block",
		"Disassembly not permitted within uninitialized memory block");

	private RuntimeCode() {
	}

	/** Whether the program's machine descriptor says code is placed at run time. */
	public static boolean expected(Program program) {
		String mapPath = program.getOptions(Program.PROGRAM_INFO)
				.getString(DescriptorHints.MAP_PATH_PROPERTY, "");
		if (mapPath == null || mapPath.isBlank()) {
			return false;
		}
		try {
			JsonObject system = DescriptorResources.loadMap(mapPath).getAsJsonObject("system");
			JsonElement v = system == null ? null : system.get(KEY);
			return v != null && EXPECTED.equals(v.getAsString());
		}
		catch (IOException | RuntimeException e) {
			return false;
		}
	}

	/** Whether {@code b} is the disassembler refusing a flow target with no image bytes. */
	static boolean isRefusal(Bookmark b) {
		if (!BookmarkType.ERROR.equals(b.getTypeString()) ||
			!BAD_CATEGORY.equals(b.getCategory())) {
			return false;
		}
		for (String r : REFUSALS) {
			if (b.getComment().startsWith(r)) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether {@code to} is memory the image does not fill: an uninitialized block, or a
	 * byte-mapped view of one. A mapped view of ROM has image bytes, and an address in no
	 * block is a different question (unmapped memory), so both answer false.
	 */
	static boolean hasNoImage(Program program, Address to) {
		MemoryBlock block = program.getMemory().getBlock(to);
		if (block == null) {
			return false;
		}
		if (!block.isMapped()) {
			return !block.isInitialized();
		}
		for (MemoryBlockSourceInfo info : block.getSourceInfos()) {
			AddressRange range = info.getMappedRange().orElse(null);
			MemoryBlock source = range == null ? null
					: program.getMemory().getBlock(range.getMinAddress());
			if (source != null) {
				return !source.isMapped() && !source.isInitialized();
			}
		}
		return false;
	}

	/** Removes the disassembler's refusal Errors at {@code site}. */
	static void clearRefusals(Program program, Address site) {
		BookmarkManager bm = program.getBookmarkManager();
		for (Bookmark b : bm.getBookmarks(site, BookmarkType.ERROR)) {
			if (isRefusal(b)) {
				bm.removeBookmark(b);
			}
		}
	}

	/** Notes that the flow at {@code site} reaches {@code to}, replacing any refusal Errors. */
	public static void note(Program program, Address site, Address to) {
		clearRefusals(program, site);
		program.getBookmarkManager().setBookmark(site, BookmarkType.ANALYSIS, CATEGORY,
			String.format("Flow into %s, " +
				"memory the image does not fill: code placed there at run time (grm-9nxj.82)", to));
	}

	/** Removes the note at {@code site}, if any. */
	public static void unnote(Program program, Address site) {
		BookmarkManager bm = program.getBookmarkManager();
		Bookmark b = bm.getBookmark(site, BookmarkType.ANALYSIS, CATEGORY);
		if (b != null) {
			bm.removeBookmark(b);
		}
	}
}
