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
package retromachines.descriptor;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.BiConsumer;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnnotationGuard;
/**
 * Applies descriptor content to a {@link Program}: struct types from the companion type archive,
 * {@code symbols[]} sets and {@code comments[]} sets. Split out of the former
 * {@code DescriptorSupport} (bead grm-rx1i.12).
 */
public final class DescriptorApply {

	private DescriptorApply() {
	}

	// ------------------------------------------------------------------
	// Data types
	// ------------------------------------------------------------------

	static void applyStructType(Program program, AddressSpace baseSpace,
			FileDataTypeManager gdtMgr, JsonObject withTypeAndStart, String source,
			MessageLog log) {

		String typeName = withTypeAndStart.get("type").getAsString();
		long start = withTypeAndStart.get("start").getAsLong();

		DataType archiveType = gdtMgr.getDataType(CategoryPath.ROOT, typeName);
		if (archiveType == null) {
			log.appendMsg("Data type '" + typeName + "' not found in " + source + " archive; skipping");
			return;
		}

		DataTypeManager programDtm = program.getDataTypeManager();
		DataType resolved = programDtm.resolve(archiveType, DataTypeConflictHandler.DEFAULT_HANDLER);

		Address addr = baseSpace.getAddress(start);
		try {
			DataUtilities.createData(program, addr, resolved, -1,
				ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
		}
		catch (Exception e) {
			log.appendMsg(
				"Failed to apply data type '" + typeName + "' at 0x" + Long.toHexString(start) +
					": " + e.getMessage());
		}
	}

	/**
	 * Applies a subregion's {@code type:} once per repeat: at {@code start}, then every
	 * {@code size} bytes through {@code repeat_to} (bead grm-9nxj.70). A subregion without
	 * {@code repeat_to} or {@code size} gets the single instance {@link #applyStructType} places.
	 * The stride is the subregion's {@code size}, not the struct's length, because hardware
	 * register files are often padded (a SNES DMA channel is 12 named registers in 16 bytes).
	 *
	 * @return the number of instances applied
	 */
	static int applyRepeatedStructType(Program program, AddressSpace baseSpace,
			FileDataTypeManager gdtMgr, JsonObject sub, String source, MessageLog log) {
		if (!sub.has("repeat_to") || !sub.has("size")) {
			applyStructType(program, baseSpace, gdtMgr, sub, source, log);
			return 1;
		}
		String typeName = sub.get("type").getAsString();
		long start = sub.get("start").getAsLong();
		long stride = sub.get("size").getAsLong();
		long last = sub.get("repeat_to").getAsLong();
		DataType archiveType = gdtMgr.getDataType(CategoryPath.ROOT, typeName);
		if (archiveType == null) {
			log.appendMsg("Data type '" + typeName + "' not found in " + source + " archive; skipping");
			return 0;
		}
		if (stride <= 0 || archiveType.getLength() > stride) {
			log.appendMsg("Data type '" + typeName + "' (" + archiveType.getLength() +
				" bytes) does not fit its repeat stride " + stride + "; skipping");
			return 0;
		}
		DataType resolved = program.getDataTypeManager()
				.resolve(archiveType, DataTypeConflictHandler.DEFAULT_HANDLER);
		int applied = 0;
		for (long at = start; at + archiveType.getLength() - 1 <= last; at += stride) {
			try {
				DataUtilities.createData(program, baseSpace.getAddress(at), resolved, -1,
					ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
				applied++;
			}
			catch (Exception e) {
				log.appendMsg("Failed to apply data type '" + typeName + "' at 0x" +
					Long.toHexString(at) + ": " + e.getMessage());
			}
		}
		return applied;
	}

	// ------------------------------------------------------------------
	// Symbols
	// ------------------------------------------------------------------

	/**
	 * Applies one {@code symbols[]} set: labels every entry, EOL-comments the ones that
	 * carry comments, and hands {@code kind: entry} addresses to {@code functionMarker}
	 * (the loader's {@code markAsFunction}, which is protected and cannot be called from
	 * here) after registering them as external entry points.
	 */
	public static void applySymbolSet(Program program, AddressSpace baseSpace, JsonObject set,
			BiConsumer<String, Address> functionMarker, MessageLog log) {
		applySymbolSet(program, baseSpace, set, functionMarker, log, true);
	}

	/**
	 * As above; {@code recordComments} says whether the EOL comments written are recorded in
	 * {@link AnalyzerCommentRecord} (bead grm-hb6.18). True for MACHINE descriptor sets -- loader
	 * output that must never be exported into a game descriptor -- and false for GAME descriptor
	 * sets, whose comments came from a human-curated descriptor, so re-exporting them is a correct
	 * round trip.
	 */
	public static void applySymbolSet(Program program, AddressSpace baseSpace, JsonObject set,
			BiConsumer<String, Address> functionMarker, MessageLog log, boolean recordComments) {

		JsonArray entries = set.getAsJsonArray("entries");
		for (JsonElement ee : entries) {
			JsonObject entry = ee.getAsJsonObject();
			long addr = entry.get("addr").getAsLong();
			String name = entry.get("name").getAsString();
			String kind = entry.has("kind") ? entry.get("kind").getAsString() : "entry";
			String comment = entry.has("comment") ? entry.get("comment").getAsString() : null;

			// Optional bank qualifier (per-game tier, design section 3b.3): an entry-level
			// `block:` overrides the set-level one; neither means the base space. An
			// unresolvable block ignores that one entry and logs (section 3.1).
			String block = entry.has("block") ? entry.get("block").getAsString()
					: set.has("block") ? set.get("block").getAsString() : null;
			Address symAddr = block == null ? baseSpace.getAddress(addr)
					: blockAddress(program, block, addr);
			if (symAddr == null) {
				log.appendMsg("Symbol '" + name + "' at 0x" + Long.toHexString(addr) +
					" names block '" + block + "', which has no such address in this program; " +
					"ignored");
				if (block != null) {
					warnUnresolvedBlock(program, "Symbol '" + name + "'", block, addr);
				}
				continue;
			}
			try {
				AnnotationGuard.applyLabel(program, symAddr, name, SourceType.IMPORTED);
				if (kind.equals("entry")) {
					program.getSymbolTable().addExternalEntryPoint(symAddr);
					functionMarker.accept(name, symAddr);
				}
				else if (kind.equals("variable")) {
					markVariable(program, symAddr);
				}
				if (comment != null) {
					// AnnotationGuard.addComment (grm-mej.4): descriptor-applied comments must
					// never clobber a USER_DEFINED one. Comments carry no SourceType, so the
					// guard uses the append-only proxy documented on that method; the comment
					// text itself is the idempotence marker, since (unlike the analyzer's
					// "bank ->" annotations) there is no shared prefix across descriptor
					// comments to key on.
					if (recordComments) {
						AnalyzerCommentRecord.append(program, symAddr, CommentType.EOL, comment,
							comment);
					}
					else {
						AnnotationGuard.addComment(program.getListing(), symAddr, CommentType.EOL,
							comment, comment);
					}
				}
			}
			catch (Exception e) {
				log.appendMsg("Failed to create symbol '" + name + "' at 0x" +
					Long.toHexString(addr) + ": " + e.getMessage());
			}
		}
	}

	/**
	 * Puts one byte of undefined data at a {@code kind: variable} symbol whose memory has contents
	 * and nothing defined there. Ghidra's EntryPointAnalyzer takes every label in such memory for a
	 * possible routine, and a snapshot's variables often decode as one (grm-8ahd). An address
	 * already known to be code (an entry point or a function) is left alone: programs do put code
	 * over the system's variables.
	 */
	private static void markVariable(Program program, Address at) throws CodeUnitInsertionException {
		MemoryBlock block = program.getMemory().getBlock(at);
		boolean code = program.getSymbolTable().isExternalEntryPoint(at) ||
			program.getFunctionManager().getFunctionAt(at) != null;
		if (!code && block != null && block.isInitialized() &&
			program.getListing().isUndefined(at, at)) {
			program.getListing().createData(at, Undefined1DataType.dataType);
		}
	}

	/**
	 * Applies one {@code comments[]} set of a game descriptor (bead grm-hb6.18): each entry's
	 * {@code eol/pre/plate/post/repeatable} text goes in through {@link AnnotationGuard#addComment}
	 * with the text itself as the idempotence marker -- append-only, so a user's comment is never
	 * clobbered and a second application writes nothing. Deliberately NOT recorded in
	 * {@link AnalyzerCommentRecord}: these came from a descriptor, and re-exporting them is a
	 * correct round trip. An unresolvable block/address logs once and ignores that entry
	 * (design section 3.1). Returns how many comments were written.
	 */
	static int applyCommentSet(Program program, AddressSpace baseSpace, JsonObject set,
			MessageLog log) {
		int written = 0;
		for (JsonElement ee : set.getAsJsonArray("entries")) {
			JsonObject entry = ee.getAsJsonObject();
			long addr = entry.get("addr").getAsLong();
			String block = entry.has("block") ? entry.get("block").getAsString()
					: set.has("block") ? set.get("block").getAsString() : null;
			Address at;
			try {
				at = block == null ? baseSpace.getAddress(addr) : blockAddress(program, block, addr);
			}
			catch (RuntimeException e) {
				at = null;
			}
			if (at == null || !program.getMemory().contains(at)) {
				log.appendMsg("Comment at 0x" + Long.toHexString(addr) +
					(block == null ? "" : " in block '" + block + "'") +
					" has no such address in this program; ignored");
				if (block != null) {
					warnUnresolvedBlock(program, "Comment", block, addr);
				}
				continue;
			}
			for (CommentType type : CommentType.values()) {
				String key = type.name().toLowerCase(Locale.ROOT);
				if (entry.has(key)) {
					String text = entry.get(key).getAsString();
					if (AnnotationGuard.addComment(program.getListing(), at, type, text, text)) {
						written++;
					}
				}
			}
		}
		return written;
	}

	/** Bookmark category prefix for {@link #warnUnresolvedBlock}; the block name is appended. */
	static final String UNRESOLVED_BLOCK_CATEGORY = "Descriptor block ";

	/**
	 * Leaves a headless-visible record that a descriptor entry named a memory block that does not
	 * resolve (bead grm-2854). {@code MessageLog} is invisible headlessly, so the log line alone
	 * left a renamed overlay (W8000_M3_B1 -> W8000_B1, grm-ic5) completely silent in every
	 * banktest and real-ROM run. A WARNING bookmark is durable, shows in dumps, and is assertable.
	 * <p>
	 * It sits at the program's minimum address because the entry has no resolvable address of its
	 * own. The category carries the block name, because a bookmark is unique per
	 * (address, type, category) and several bad names must not overwrite each other. The text
	 * suggests near spellings via {@link TypedAddress#nearSpaceNames}.
	 */
	static void warnUnresolvedBlock(Program program, String what, String blockName, long addr) {
		MemoryBlock existing = program.getMemory().getBlock(blockName);
		String message;
		if (existing != null) {
			message = what + " at 0x" + Long.toHexString(addr) + " names block '" + blockName +
				"', which does not contain that address; ignored";
		}
		else {
			List<String> near = TypedAddress.nearSpaceNames(blockName, blockNames(program));
			message = what + " at 0x" + Long.toHexString(addr) + " names block '" + blockName +
				"', which does not exist in this program; ignored" + (near.isEmpty() ? ""
						: " (did you mean " + String.join(" or ", near) + "?)");
		}
		Address where = program.getMinAddress();
		if (where == null) {
			return;
		}
		program.getBookmarkManager().setBookmark(where, BookmarkType.WARNING,
			UNRESOLVED_BLOCK_CATEGORY + blockName, message);
	}

	/** Names of every memory block in the program. */
	static List<String> blockNames(Program program) {
		List<String> names = new ArrayList<>();
		for (MemoryBlock b : program.getMemory().getBlocks()) {
			names.add(b.getName());
		}
		return names;
	}

	/** {@code offset} in the address space of memory block {@code blockName}, or null. */
	public static Address blockAddress(Program program, String blockName, long offset) {
		MemoryBlock block = program.getMemory().getBlock(blockName);
		if (block == null) {
			return null;
		}
		try {
			Address a = block.getStart().getAddressSpace().getAddress(offset);
			return block.contains(a) ? a : null;
		}
		catch (RuntimeException e) {
			return null;
		}
	}
}
