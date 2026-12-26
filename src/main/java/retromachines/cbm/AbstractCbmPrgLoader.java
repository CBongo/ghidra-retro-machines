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
package retromachines.cbm;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.google.gson.JsonObject;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.ByteProviderWrapper;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;

import retromachines.descriptor.AbstractDescriptorProgramLoader;
import retromachines.descriptor.DescriptorResources;
import retromachines.basic.MsBasicWalker;
import retromachines.support.RetroAnalysisDefaults;
/**
 * Shared descriptor-driven loader for Commodore-family {@code .prg} files.
 * <p>
 * Reads the 2-byte little-endian load address header, places the program bytes at that
 * address, and builds the selected machine's memory map (always-visible regions, optional
 * banked windows, register structs, symbols, and user-supplied ROM slots) from its bundled
 * compiled descriptor and data-type archive. The descriptor-driven part lives in
 * {@link AbstractDescriptorProgramLoader}; machine-specific behavior is confined to small
 * subclass hooks.
 * <p>
 * A PC64 {@code .P00} container ({@link P00File}, detected by its magic) is accepted too: the
 * 26-byte header is stripped and its file name stands in for the provider's name. A program named
 * {@code EA_BOOT_<XXXX>} ({@link EaBootImage#entryOf}) is entered at that address, inside the
 * loaded range, rather than at the load address (grm-z4va).
 */
// Public (rather than package-private, as it was until grm-hap item 4) so the banktest
// harness can reach getPrgPlacement. Its concrete subclasses -- C64PrgLoader,
// PetPrgLoader, C128PrgLoader, Cbm1541PrgLoader -- are public loaders already.
public abstract class AbstractCbmPrgLoader extends AbstractDescriptorProgramLoader {

	/** Constructs a descriptor-driven Commodore PRG loader. */
	public AbstractCbmPrgLoader() {
	}

	// Safety fallback only: each descriptor names its preferred language. Our generic NMOS 6502 (grm-yvmw) is
	// used solely if that language is unavailable.
	private static final String FALLBACK_LANGUAGE_ID = "6502:LE:16:nmos";
	private static final String COMPILER_SPEC_ID = "default";

	/** A CBM PRG's payload starts after its 2-byte load-address header. */
	@Override
	protected boolean namesImageBlockPrg(long fileOffset) {
		return fileOffset == 2;
	}


	/**
	 * Extra recognition after the generic .prg/header/length checks.
	 *
	 * @param provider the candidate PRG byte provider
	 * @param loadAddress the little-endian load address from the PRG header
	 * @param payloadLength the number of bytes after the PRG header
	 * @return whether this machine-specific loader recognizes the candidate
	 */
	protected boolean recognizesPrg(ByteProvider provider, long loadAddress, long payloadLength) {
		return true;
	}

	/**
	 * Performs machine-specific work after every PRG slice has been placed.
	 *
	 * @param program the program receiving the PRG
	 * @param slices the placed PRG slices
	 * @param provider the PRG, from its load address on
	 * @param programName the program's name in its container
	 * @param log the import log
	 */
	protected void afterPrgPlacement(Program program, List<PrgSlice> slices, ByteProvider provider,
			String programName, MessageLog log) {
	}

	/** A provider's identity once any P00 wrapping is stripped: its bytes and its program name. */
	private record Unwrapped(ByteProvider provider, String name, String problem, boolean p00) {
	}

	/**
	 * Strips a {@code .P00} header (grm-z4va): the returned provider starts at the PRG's 2-byte
	 * load address and the name is the header's. Any other provider is returned as it is. A
	 * rejected P00 comes back with {@code problem} set.
	 */
	private static Unwrapped unwrapP00(ByteProvider provider) throws IOException {
		long length = provider.length();
		if (length >= 8) {
			byte[] head = provider.readBytes(0, 8);
			if (P00File.hasMagic(head)) {
				byte[] header = provider.readBytes(0, Math.min(length, P00File.HEADER_LENGTH));
				P00File.Header h = P00File.parse(header, length);
				if (h.problem() != null) {
					return new Unwrapped(null, null, h.problem(), true);
				}
				return new Unwrapped(new ByteProviderWrapper(provider, P00File.HEADER_LENGTH,
					length - P00File.HEADER_LENGTH), h.name(), null, true);
			}
		}
		return new Unwrapped(provider, provider.getName(), null, false);
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider original)
			throws IOException {
		List<LoadSpec> loadSpecs = new ArrayList<>();

		Unwrapped u = unwrapP00(original);
		if (u.problem() != null) {
			return loadSpecs;
		}
		ByteProvider provider = u.provider();
		boolean p00 = u.p00();
		String name = u.name();
		if (!p00 && (name == null || !name.toLowerCase(Locale.ROOT).endsWith(".prg"))) {
			return loadSpecs;
		}
		if (provider.length() < 2) {
			return loadSpecs;
		}
		long loadAddress = (provider.readByte(1) & 0xffL) << 8 |
			(provider.readByte(0) & 0xffL);
		if (!recognizesPrg(provider, loadAddress, provider.length() - 2)) {
			return loadSpecs;
		}

		DescriptorResources.addLoadSpecs(this, getMapPath(), FALLBACK_LANGUAGE_ID, COMPILER_SPEC_ID,
			true, loadSpecs);
		return loadSpecs;
	}

	@Override
	public void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {

		MessageLog log = settings.log();
		Unwrapped unwrapped = unwrapP00(settings.provider());
		if (unwrapped.problem() != null) {
			log.appendMsg(unwrapped.problem());
			throw new IOException(unwrapped.problem());
		}
		ByteProvider provider = unwrapped.provider();
		String programName = unwrapped.name();

		Map<String, RomSource> romPaths = readRomPaths(settings);

		// --- Load the descriptor JSON ---
		JsonObject map;
		try {
			map = loadMap();
		}
		catch (IOException e) {
			log.appendMsg("Failed to load " + getMapPath() + ": " + e.getMessage());
			return;
		}
		RetroAnalysisDefaults.apply(program, log, getName());

		// --- Open the bundled IO-chip register struct archive ---
		FileDataTypeManager gdtMgr = null;
		try {
			gdtMgr = openGdt();
		}
		catch (IOException e) {
			log.appendMsg("Failed to open " + getGdtPath() + ": " + e.getMessage());
		}

		try {
			AddressSpace baseSpace = program.getAddressFactory().getDefaultAddressSpace();

			// --- Read the 2-byte LE load address header ---
			int loadAddrLow = provider.readByte(0) & 0xFF;
			int loadAddrHigh = provider.readByte(1) & 0xFF;
			long loadAddr = (loadAddrHigh << 8) | loadAddrLow;
			long prgLength = provider.length() - 2;
			// grm-z15: a bare 2-byte load-address header with no payload is a legal (if
			// degenerate) PRG -- accept it and build the full memory map/symbols, just
			// with no PRG bytes to place. See the prgLength == 0 handling below.
			if (prgLength > 0x10000) {
				throw new IOException("PRG payload is " + prgLength +
					" bytes; a 16-bit CBM image may contain at most 65536 bytes");
			}
			boolean wrapped = prgLength > 0x10000 - loadAddr;
			// grm-t3n.5: where the bytes finally land is decided by simulating the KERNAL
			// store loop (a machine whose descriptor declares no kernal_load: section gets a
			// plain contiguous, wrapping copy). Blocks are built from this final image, not
			// from the file layout.
			CbmKernalLoad.Result kernalLoad = CbmKernalLoad.load(CbmKernalLoad.fromMap(map),
				(int) loadAddr, prgLength == 0 ? new byte[0] : provider.readBytes(2, prgLength));
			for (String note : kernalLoad.notes()) {
				log.appendMsg(note);
			}
			List<PrgSlice> prgSlices = planPrgSlices(map, kernalLoad);
			// The slices, the blocks they are carved into and the persisted placement are the
			// descriptor-driven base's work; loadedSlices is what entry resolution consumes.
			List<LoadedSlice> loadedSlices = buildImage(program, provider, map, gdtMgr, romPaths,
				prgSlices, prgLength != 0, log);
			afterPrgPlacement(program, prgSlices, provider, programName, log);

			applySymbolSets(program, baseSpace, map, settings, log);

			// --- Program entry point ---
			labelEntryPoint(program, baseSpace, provider, programName, loadAddr, prgLength,
				wrapped, loadedSlices, log);

			labelAutostartEntries(program, baseSpace, kernalLoad.image(), map, prgLength,
				loadedSlices, log);

			applyGameDescriptor(program, baseSpace, provider, loadedSlices, log);

			// Remember the ROM paths used (GUI only) so the next import defaults to them.
			saveRomPreferences(settings);
		}
		finally {
			if (gdtMgr != null) {
				gdtMgr.close();
			}
		}
	}

	/** Labels the program entry point (and marks a function there when it is honest to). */
	private void labelEntryPoint(Program program, AddressSpace baseSpace, ByteProvider provider,
			String programName, long loadAddr, long prgLength, boolean wrapped, List<LoadedSlice> loadedSlices,
			MessageLog log) {
		// A BASIC-start PRG's bytes at the load address are the first BASIC line's
		// link, not machine code -- marking a function there (the unconditional
		// behavior prior to grm-odt.1) mislabels every such PRG. A CBM BASIC analyzer
		// walks the tokenized line chain and, if it finds a SYS line, marks the real
		// ML entry point instead; this loader's job is only to recognize the case (a
		// structural sniff of the line-link chain -- see MsBasicWalker.isBasicStart,
		// which never compares loadAddr against a hardcoded address such as $0801)
		// and stay out of the analyzer's way.
		if (prgLength == 0) {
			// grm-z15: a zero-payload PRG places no bytes anywhere, so planPrgSlices/
			// resolvePrgAddress have nothing to resolve -- the old code fell through to
			// the "No placed PRG slice contains load address" IOException below, caught
			// and logged as an ugly "Failed to set entry point". The memory map was
			// already fully built above; just label the load address in base space
			// directly. Not attempting basicStart detection here: a zero-length payload
			// is trivially not a BASIC program.
			try {
				Address entryAddr = baseSpace.getAddress(loadAddr);
				program.getSymbolTable().createLabel(entryAddr, "entry", SourceType.IMPORTED);
				program.getSymbolTable().addExternalEntryPoint(entryAddr);
				MemoryBlock entryBlock = program.getMemory().getBlock(entryAddr);
				if (entryBlock != null && entryBlock.isExecute()) {
					markAsFunction(program, "entry", entryAddr);
				}
				log.appendMsg("zero-payload PRG: built the memory map; no program bytes to " +
					"place (labelled the load address $" + Long.toHexString(loadAddr) + ")");
			}
			catch (Exception e) {
				log.appendMsg("Failed to set entry point: " + e.getMessage());
			}
		}
		else {
			boolean basicStart = !wrapped && looksLikeBasicStart(provider, loadAddr, prgLength);
			try {
				Address entryAddr = resolvePrgAddress(program, loadAddr, loadedSlices);
				if (entryAddr == null) {
					throw new IOException("No placed PRG slice contains load address $" +
						Long.toHexString(loadAddr));
				}
				// grm-z4va: a program named EA_BOOT_<XXXX> is entered at XXXX when that lies in
				// the loaded range; the load address then only gets a load_start label.
				int named = EaBootImage.entryOf(programName);
				if (!basicStart && !wrapped && named >= loadAddr && named < loadAddr + prgLength) {
					Address namedAddr = resolvePrgAddress(program, named, loadedSlices);
					if (namedAddr != null) {
						program.getSymbolTable().createLabel(entryAddr, "load_start",
							SourceType.IMPORTED);
						log.appendMsg("entry $" + Long.toHexString(named) + " taken from the " +
							"program name " + programName + " (load address $" +
							Long.toHexString(loadAddr) + ")");
						entryAddr = namedAddr;
					}
				}
				program.getSymbolTable().createLabel(entryAddr,
					entryAddr.getAddressSpace().equals(baseSpace) ? "entry" : "load_start",
					SourceType.IMPORTED);
				MemoryBlock entryBlock = program.getMemory().getBlock(entryAddr);
				boolean executableEntry = entryBlock != null && entryBlock.isExecute();
				// grm-z15: addExternalEntryPoint (SymbolTable) merely records the address in
				// the entry-point set -- it has no executability requirement and makes no
				// code assumption, so call it unconditionally (this restores the pre-rework
				// behavior; a load address landing in a non-executable block, e.g. the
				// P6510 io block at $0000, must not be silently dropped from the entry-point
				// set). Only the function mark below stays gated on executability.
				program.getSymbolTable().addExternalEntryPoint(entryAddr);
				if (basicStart) {
					log.appendMsg("PRG looks like a BASIC-start program (well-formed line-link " +
						"chain at 0x" + Long.toHexString(loadAddr) + "); not marking a function " +
						"there -- a CBM BASIC analyzer can locate the real ML entry from a SYS line");
				}
				else if (executableEntry) {
					markAsFunction(program, "entry", entryAddr);
				}
				else {
					log.appendMsg("PRG load start $" + Long.toHexString(loadAddr) +
						" is in non-executable block " +
						(entryBlock == null ? "<none>" : entryBlock.getName()) +
						"; recorded an external entry point but did not mark a function there");
				}
				if (!entryAddr.getAddressSpace().equals(baseSpace)) {
					log.appendMsg("PRG load start $" + Long.toHexString(loadAddr) + " is in " +
						entryAddr.getAddressSpace().getName() +
						" beneath the initial-state ROM/IO mapping; no duplicate base entry was created");
				}
			}
			catch (Exception e) {
				log.appendMsg("Failed to set entry point: " + e.getMessage());
			}
		}
	}

	/**
	 * Labels AUTOSTART entry points (grm-w0j7): vectors / stack words the PRG overwrote, found
	 * statically from the placed bytes by {@link CbmAutostart}. Only what the descriptor's
	 * {@code autostart:} section declares is looked for. Never throws; every failure degrades to a
	 * log line.
	 */
	private void labelAutostartEntries(Program program, AddressSpace baseSpace,
			int[] image, JsonObject map, long prgLength, List<LoadedSlice> loadedSlices,
			MessageLog log) {
		try {
			CbmAutostart.Config config = CbmAutostart.fromMap(map);
			if (config.isEmpty() || prgLength == 0) {
				return;
			}
			CbmAutostart.Result result = CbmAutostart.detect(config,
				a -> a < 0 || a > 0xFFFF ? -1 : image[a]);
			for (String note : result.notes()) {
				log.appendMsg(note);
			}
			for (CbmAutostart.Entry entry : result.entries()) {
				labelAutostartEntry(program, baseSpace, loadedSlices, entry, log);
			}
		}
		catch (Exception e) {
			log.appendMsg("autostart detection skipped: " + e);
		}
	}

	/**
	 * Resolves a per-game descriptor (grm-hb6.30) from the provider's own content sha256 -- so a
	 * loose {@code .prg} and the same file inside a disk image resolve alike -- records it in
	 * Program Info, and applies its {@code entries:} (game level, then member level). With no
	 * match nothing happens at all. Never throws.
	 */
	private void applyGameDescriptor(Program program, AddressSpace baseSpace,
			ByteProvider provider, List<LoadedSlice> loadedSlices, MessageLog log) {
		try {
			C64GameDescriptors.Resolution r = C64GameDescriptors.resolve(provider, log);
			if (r == null) {
				return;
			}
			C64GameDescriptors.record(program, r);
			List<JsonObject> entries = r.entries();
			log.appendMsg("C64 game descriptor resolved: " + r.path() + " ('" + r.gameId() +
				"', member '" + r.memberName() + "'); applying " + entries.size() + " entries");
			for (JsonObject entry : entries) {
				applyGameEntry(program, baseSpace, loadedSlices, entry, log);
			}
		}
		catch (RuntimeException e) {
			log.appendMsg("C64 game descriptor skipped: " + e);
		}
	}

	private void applyGameEntry(Program program, AddressSpace baseSpace,
			List<LoadedSlice> loadedSlices, JsonObject entry, MessageLog log) {
		int target = entry.get("addr").getAsInt() & 0xFFFF;
		String name = entry.get("name").getAsString();
		boolean function = "function".equals(entry.get("kind").getAsString());
		String desc = "game descriptor entry " + name + " $" + String.format("%04X", target);
		try {
			Address placed = resolvePrgAddress(program, target, loadedSlices);
			Address addr = placed != null ? placed : baseSpace.getAddress(target);
			program.getSymbolTable().createLabel(addr, name, SourceType.IMPORTED);
			if (entry.has("comment")) {
				program.getListing().setComment(addr, CommentType.EOL,
					entry.get("comment").getAsString());
			}
			if (!function) {
				log.appendMsg(desc + " (labelled)");
				return;
			}
			program.getSymbolTable().addExternalEntryPoint(addr);
			MemoryBlock block = program.getMemory().getBlock(addr);
			if (placed != null && block != null && block.isExecute()) {
				markAsFunction(program, name, addr);
				log.appendMsg(desc + " (in " + addr.getAddressSpace().getName() +
					"; labelled, entry point, function)");
			}
			else {
				log.appendMsg(desc + " (" + (placed == null ? "outside the PRG's placed bytes"
						: "in a non-executable block") + "; labelled and entry point only)");
			}
		}
		catch (Exception e) {
			log.appendMsg(desc + ": failed to apply: " + e.getMessage());
		}
	}

	private void labelAutostartEntry(Program program, AddressSpace baseSpace,
			List<LoadedSlice> loadedSlices, CbmAutostart.Entry entry, MessageLog log) {
		String desc = "autostart " + entry.vector() + " word $" +
			String.format("%04X", entry.word()) + " -> $" + String.format("%04X", entry.target());
		try {
			int target = entry.target() & 0xFFFF;
			Address placed = resolvePrgAddress(program, target, loadedSlices);
			Address addr = placed != null ? placed : baseSpace.getAddress(target);
			program.getSymbolTable().createLabel(addr, entry.label(), SourceType.IMPORTED);
			program.getSymbolTable().addExternalEntryPoint(addr);
			MemoryBlock block = program.getMemory().getBlock(addr);
			if (placed != null && block != null && block.isExecute()) {
				markAsFunction(program, entry.label(), addr);
				log.appendMsg(desc + " (in " + addr.getAddressSpace().getName() +
					"; labelled, entry point, function)");
			}
			else {
				log.appendMsg(desc + " (" + (placed == null ? "outside the PRG's placed bytes"
						: "in a non-executable block") + "; labelled and entry point only)");
			}
		}
		catch (Exception e) {
			log.appendMsg(desc + ": failed to label: " + e.getMessage());
		}
	}

	// ------------------------------------------------------------------
	// Descriptor / archive loading
	// ------------------------------------------------------------------

	/**
	 * {@link MsBasicWalker#isBasicStart} over this PRG's raw bytes (2-byte load-address
	 * header already consumed by the caller).
	 *
	 * @param provider the PRG byte provider, including its two-byte header
	 * @param loadAddr the PRG load address
	 * @param prgLength the payload length, excluding the header
	 * @return whether the payload starts with a structurally valid BASIC line
	 */
	protected static boolean looksLikeBasicStart(ByteProvider provider, long loadAddr,
			long prgLength) {
		long limitAddr = loadAddr + prgLength;
		MsBasicWalker.ByteSource src = addr -> {
			if (addr < loadAddr || addr >= limitAddr) {
				return -1;
			}
			try {
				return provider.readByte((addr - loadAddr) + 2) & 0xFF;
			}
			catch (IOException e) {
				return -1;
			}
		};
		return MsBasicWalker.isBasicStart(src, loadAddr, limitAddr);
	}

	/** The final image as source spans: maximal runs ascending in address AND file offset, in
	 *  file order. A contiguous load gives the same one or two spans (the second after a wrap)
	 *  the loader always planned. */
	private static List<SourceSpan> spansOf(CbmKernalLoad.Result load) {
		List<SourceSpan> spans = new ArrayList<>();
		int[] source = load.source();
		int a = 0;
		while (a < source.length) {
			if (source[a] < 0) {
				a++;
				continue;
			}
			int b = a;
			while (b + 1 < source.length && source[b + 1] == source[b] + 1) {
				b++;
			}
			spans.add(new SourceSpan(a, b - a + 1, 2L + source[a]));
			a = b + 1;
		}
		spans.sort((x, y) -> Long.compare(x.fileOffset(), y.fileOffset()));
		return spans;
	}

	private List<PrgSlice> planPrgSlices(JsonObject map, CbmKernalLoad.Result load)
			throws IOException {
		return planSlices(map, spansOf(load), "CBM PRG");
	}
}
