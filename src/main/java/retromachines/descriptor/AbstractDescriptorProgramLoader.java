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

import java.io.File;
import java.io.IOException;
import java.nio.file.AccessMode;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.framework.model.DomainObject;
import ghidra.framework.options.Options;
import ghidra.framework.preferences.Preferences;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.SystemUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import retromachines.descriptor.DescriptorMemory.Perms;

import retromachines.cbm.AbstractCbmPrgLoader;
import retromachines.support.OptionTooltip;
import retromachines.support.RomFileOption;
import retromachines.dispatch.SelectRows;
import retromachines.banking.WindowPlanner;
/**
 * Machine-independent half of the descriptor-driven program loaders (extracted from the former
 * {@code AbstractCbmPrgLoader}, bead grm-1.10.4): descriptor and data-type-archive loading, the
 * ROM-slot and symbol-set import options, block, window and overlay realization, placement of
 * program bytes into RAM targets, and the persisted placement slices. What a program file looks
 * like, and where its entry point is, belongs to the subclass: {@link AbstractCbmPrgLoader} for
 * the Commodore {@code .prg} family, {@code AppleProgramLoader} (planned, bead grm-1.10.4 phase 2) for Apple II.
 */
// Public so the banktest harness can reach getPrgPlacement through either family's loaders.
public abstract class AbstractDescriptorProgramLoader extends AbstractProgramWrapperLoader {

	/** Bookmark category of the stages of a disk that the import booted. */
	public static final String STAGE_CATEGORY = "Boot stage";

	/** Constructs a descriptor-driven program loader. */
	public AbstractDescriptorProgramLoader() {
	}

	// The ONE persisted fact about PRG placement. Load address, payload length and the
	// wrap flag used to be persisted alongside it as three more Program-Info properties
	// (and C64PrgLoader wrote a duplicate "Retro Machines.C64 PRG *" set on top of that,
	// eight in all); every one of them is a function of these slices, so they were four
	// copies of the same truth that could disagree. They are derived on demand now --
	// see {@link PrgPlacement} (grm-hap item 4).
	static final String PRG_SLICES_PROPERTY = "Retro Machines.CBM PRG Slices";

	/**
	 * Returns this machine's compiled descriptor.
	 *
	 * @return the bundled compiled-descriptor resource path for this machine
	 */
	protected abstract String getMapPath();

	/**
	 * Derives the companion data-type archive path from the descriptor path.
	 *
	 * @return the bundled data-type archive path corresponding to {@link #getMapPath()}
	 */
	protected String getGdtPath() {
		String mapPath = getMapPath();
		return mapPath.endsWith(".map") ? mapPath.substring(0, mapPath.length() - 4) + ".gdt"
				: mapPath + ".gdt";
	}

	/**
	 * Returns the machine identifier used for persisted loader preferences.
	 *
	 * @return the stable descriptor machine identifier
	 */
	protected abstract String getMachineId();

	/**
	 * Tests whether a descriptor node accepts additional PRG slices.
	 *
	 * @param node a descriptor node that may describe an additional PRG placement target
	 * @return whether the node accepts PRG placement
	 */
	protected boolean isAdditionalPrgTarget(JsonObject node) {
		return node.has("prg_placeable") && node.get("prg_placeable").getAsBoolean();
	}


	/** A run of program bytes: CPU addresses {@code start..start+length-1} come from the
	 *  provider's bytes at {@code fileOffset}. */
	public record SourceSpan(long start, long length, long fileOffset) {
		long end() {
			return start + length - 1;
		}
	}

	public static record RamTarget(String name, long start, long end, String kind) {}

	public static record PrgSlice(RamTarget target, long start, long length, long fileOffset) {
		long end() {
			return start + length - 1;
		}
	}

	/** One persisted PRG slice, in original file order. */
	public static record LoadedSlice(long fileOffset, long length, String spaceName, long start) {
		boolean contains(long cpuAddress) {
			return cpuAddress >= start && cpuAddress < start + length;
		}
	}

	// --- Optional user-supplied ROM loading (bead grm-mbm) --------------------------------
	// Slots are derived from the compiled descriptor's rom_images object. Its `occupant`
	// names the target block; despite that historical field name, a fixed region is also a
	// valid target (PET), as is a banked-window occupant (C64).
	// A slot is either one `occupant` (offset 0, block size must equal the slot size) or a
	// `targets` list (bead grm-1.10.25): one file feeding several blocks, each from the slice
	// [offset, offset + block size) of the file.
	private record RomTarget(String name, long offset) {}

	private record RomSlot(String image, List<RomTarget> targets, boolean multi,
			String optionName, String cmdArg, String prefKey, long size,
			Map<Long, Long> accepts) {
		String targetNames() {
			return String.join(", ", targets.stream().map(RomTarget::name).toList());
		}
	}

	/** A user-supplied ROM file bound to one target block. {@code slotSize} is the size the
	 *  file must have, or -1 for the single-occupant form, where it is the block's own size.
	 *  {@code accepts} maps other accepted file sizes to the offset of the slot's image within
	 *  such a file (a slot's {@code accepts:} list); it is added to the target's own offset. */
	public record RomSource(RomFile file, long offset, long slotSize,
			Map<Long, Long> accepts) {}

	/** One user-supplied ROM path, shared by every target of its slot so that the file is
	 *  stored in the program once per load rather than once per target. */
	static final class RomFile {
		final String path;
		FileBytes bytes;

		RomFile(String path) {
			this.path = path;
		}
	}

	private List<RomSlot> romSlots() throws IOException {
		List<RomSlot> result = new ArrayList<>();
		JsonObject images = loadMap().getAsJsonObject("rom_images");
		if (images == null) {
			return result;
		}
		for (Map.Entry<String, JsonElement> entry : images.entrySet()) {
			String image = entry.getKey();
			JsonObject descriptor = entry.getValue().getAsJsonObject();
			String optionStem = optionStem(image);
			List<RomTarget> targets = new ArrayList<>();
			boolean multi = descriptor.has("targets");
			if (multi) {
				for (JsonElement te : descriptor.getAsJsonArray("targets")) {
					JsonObject t = te.getAsJsonObject();
					targets.add(new RomTarget(t.get("occupant").getAsString(),
						t.get("offset").getAsLong()));
				}
			}
			else {
				targets.add(new RomTarget(descriptor.get("occupant").getAsString(), 0));
			}
			Map<Long, Long> accepts = new LinkedHashMap<>();
			if (descriptor.has("accepts")) {
				for (JsonElement ae : descriptor.getAsJsonArray("accepts")) {
					JsonObject a = ae.getAsJsonObject();
					accepts.put(a.get("size").getAsLong(), a.get("offset").getAsLong());
				}
			}
			result.add(new RomSlot(image, targets, multi,
				image.toUpperCase(Locale.ROOT) + " ROM path",
				Loader.COMMAND_LINE_ARG_PREFIX + "-" + optionStem + "Rom",
				"retromachines." + getMachineId() + "." + optionStem + "RomPath",
				descriptor.get("size").getAsLong(), accepts));
		}
		return result;
	}

	private static String optionStem(String image) {
		StringBuilder result = new StringBuilder();
		boolean capitalize = false;
		for (int i = 0; i < image.length(); i++) {
			char c = image.charAt(i);
			if (!Character.isLetterOrDigit(c)) {
				capitalize = result.length() > 0;
				continue;
			}
			result.append(capitalize ? Character.toUpperCase(c) : c);
			capitalize = false;
		}
		return result.toString();
	}

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		List<Option> options = super.getDefaultOptions(provider, loadSpec, domainObject,
			loadIntoProgram, mirrorFsLayout);
		// Pre-fill from remembered paths in the GUI only; a headless/command-line import must
		// not draw ROM paths from the persistent preferences (only from the -<arg> value).
		boolean gui = !SystemUtilities.isInHeadlessMode();
		try {
			for (RomSlot slot : romSlots()) {
			String saved = gui ? Preferences.getProperty(slot.prefKey(), "", true) : "";
			options.add(new RomFileOption(slot.optionName(), saved, slot.cmdArg(),
				OptionTooltip.of("Optional " + slot.size() + "-byte " +
					slot.image().toUpperCase(Locale.ROOT) + " ROM dump; its bytes fill the " +
					slot.targetNames() + (slot.targets().size() > 1 ? " blocks" : " block") +
						", which are otherwise left uninitialized.",
					slot.cmdArg() + " <path>")));
			}
		}
		catch (IOException e) {
			// load() reports an unreadable descriptor; omit only its derived ROM options here.
		}
		// A checkbox per descriptor symbol set (bead grm-zlj), defaulting to the set's
		// descriptor `default:`. Lets the user apply or skip any set at import -- notably to
		// enable the off-by-default BASIC/KERNAL zero-page and page-2/3 variable labels.
		for (Map.Entry<String, Boolean> set : symbolSetDefaults().entrySet()) {
			// Typed builder: see NesRomLoader.getDefaultOptions (12.2, GP-6483).
			options.add(Option.newBoolean(symbolOptionName(set.getKey()))
					.value(set.getValue())
					.commandLineArgument(symbolOptionArg(set.getKey()))
					.group("Symbol sets")
					.description(OptionTooltip.of("Apply the '" + set.getKey() +
						"' descriptor symbol set (labels for its ROM routines / RAM variables).",
						symbolOptionArg(set.getKey()) + " true|false"))
					.build());
		}
		return options;
	}

	/** Ordered map of symbol-set name -&gt; descriptor {@code default:}, read from the compiled
	 *  map. Empty if the map cannot be read (the checkboxes are then simply omitted and
	 *  {@link #load} applies each set's descriptor default). */
	private Map<String, Boolean> symbolSetDefaults() {
		Map<String, Boolean> result = new LinkedHashMap<>();
		try {
			JsonArray symbolSets = loadMap().getAsJsonArray("symbols");
			if (symbolSets != null) {
				for (JsonElement se : symbolSets) {
					JsonObject set = se.getAsJsonObject();
					result.put(set.get("set").getAsString(),
						set.has("default") && set.get("default").getAsBoolean());
				}
			}
		}
		catch (IOException e) {
			// No map -> no symbol checkboxes; load() falls back to descriptor defaults.
		}
		return result;
	}

	private static String symbolOptionName(String setName) {
		return "Apply symbols: " + setName;
	}

	private static String symbolOptionArg(String setName) {
		return Loader.COMMAND_LINE_ARG_PREFIX + "-symbols-" + setName;
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		List<RomSlot> slots;
		try {
			slots = romSlots();
		}
		catch (IOException e) {
			return "Failed to read " + getMapPath() + ": " + e.getMessage();
		}
		for (RomSlot slot : slots) {
			String path = OptionUtils.getOption(slot.optionName(), options, "");
			if (path == null || path.isBlank()) {
				continue;
			}
			File f = new File(path.trim());
			if (!f.isFile()) {
				return slot.optionName() + ": file not found: " + path;
			}
			// An `accepts:` size is a larger dump that holds the image (Apple's 20/32 KiB dumps).
			if (f.length() != slot.size() && !slot.accepts().containsKey(f.length())) {
				return slot.optionName() + ": expected " + slot.size() + " bytes but " +
					f.getName() + " is " + f.length() + " bytes";
			}
		}
		return super.validateOptions(provider, loadSpec, options, program);
	}


	@Override
	protected void createDefaultMemoryBlocks(Program program, ImporterSettings settings) {
		// The descriptor memory map already covers the 6502 pspec's ZERO_PAGE/STACK
		// ranges; suppress the stock loader's conflict log noise (bead grm-rua).
		DescriptorMemory.createDefaultMemoryBlocksQuietly(program, settings.log());
	}


	/** User-supplied ROM image paths (bead grm-mbm), keyed by descriptor image name. */
	protected final Map<String, RomSource> readRomPaths(ImporterSettings settings) throws IOException {
		Map<String, RomSource> romPaths = new HashMap<>();
		for (RomSlot slot : romSlots()) {
			String path = OptionUtils.getOption(slot.optionName(), settings.options(), "");
			if (path != null && !path.isBlank()) {
				RomFile file = new RomFile(path.trim());
				for (RomTarget t : slot.targets()) {
					romPaths.put(t.name(), new RomSource(file, t.offset(),
						slot.multi() ? slot.size() : -1, slot.accepts()));
				}
			}
		}
		return romPaths;
	}

	/** True when every enumerated window carries {@code select:} rows (no states table needed). */
	private static boolean allWindowsSelect(JsonArray windows) {
		for (JsonElement we : windows) {
			JsonObject w = we.getAsJsonObject();
			if (w.has("occupants") && !w.has("select")) {
				return false;
			}
		}
		return true;
	}

	/** Banked windows: home occupant in base space, alternates in overlay spaces. */
	private void realizeBankedWindows(Program program, AddressSpace baseSpace, JsonObject map,
			FileDataTypeManager gdtMgr, Map<String, RomSource> romPaths,
			Map<String, List<PrgSlice>> slicesByTarget, FileBytes prgFileBytes,
			Map<String, AddressSpace> placementSpaces, MessageLog log) throws IOException {
		JsonArray windows = map.has("windows") ? map.getAsJsonArray("windows") : new JsonArray();
		JsonObject banking = map.getAsJsonObject("banking");
		if (windows.isEmpty()) {
			// A fixed-map machine such as the PET has no banked-window work.
		}
		else if (banking == null || !banking.has("initial_state") ||
				(!banking.has("states") && !allWindowsSelect(windows))) {
			// grm-z15: skipping window setup is only honest when nothing needed it. If a
			// PRG slice targets a banked-window occupant, that occupant would never get a
			// placement space and persistPrgPlacement would abort deep in the pipeline
			// with a confusing "No address space was created" error -- fail up front with
			// a clear message naming the unsatisfiable placement instead.
			List<String> stranded = windowOccupantSliceTargets(windows, slicesByTarget);
			if (!stranded.isEmpty()) {
				throw new IOException(getMapPath() + " banking section is incomplete (need " +
					"initial_state and states), but the PRG needs a banked-window placement " +
					"for " + String.join(", ", stranded) + "; cannot import");
			}
			log.appendMsg(getMapPath() + " banking section incomplete " +
				"(need initial_state and states); skipping banked-window setup");
		}
		else {
			int initialState = banking.get("initial_state").getAsInt();
			JsonObject homeState = null;
			if (banking.has("states")) {
				for (JsonElement se : banking.getAsJsonArray("states")) {
					JsonObject state = se.getAsJsonObject();
					if (state.get("value").getAsInt() == initialState) {
						homeState = state;
						break;
					}
				}
			}
			if (homeState == null && banking.has("states")) {
				log.appendMsg("banking.initial_state " + initialState +
					" not found in banking.states; skipping window setup");
			}

			for (JsonElement we : windows) {
				JsonObject window = we.getAsJsonObject();
				String windowName = window.get("name").getAsString();
				String homeOccupantName = homeState != null && homeState.has(windowName)
						? homeState.get(windowName).getAsString()
						: null;
				// grm-1.10.23: a select window's home is its matching row's read occupant.
				SelectRows.Row homeRow = SelectRows.resolve(SelectRows.parse(window), initialState);
				if (homeRow != null) {
					homeOccupantName = homeRow.read();
				}

				List<WindowPlanner.NamedCandidate> occupantCandidates = new ArrayList<>();
				JsonArray occupants = window.getAsJsonArray("occupants");
				FileDataTypeManager gdtMgrForCandidates = gdtMgr;
				for (JsonElement oe : occupants) {
					JsonObject occupant = oe.getAsJsonObject();
					String occupantName = occupant.get("name").getAsString();
					occupantCandidates.add(new WindowPlanner.NamedCandidate(occupantName,
						(p, bs, isHome, l) -> createWindowOccupant(p, bs, occupant, window,
							isHome, gdtMgrForCandidates, romPaths,
							slicesByTarget.get(occupantName), prgFileBytes, placementSpaces, l)));
				}
				WindowPlanner.placeHomeInBaseWindow(program, baseSpace, occupantCandidates,
					homeOccupantName, log);
			}
		}
	}

	/** Applies the descriptor symbol sets the per-set import options (or defaults) enable. */
	protected final void applySymbolSets(Program program, AddressSpace baseSpace, JsonObject map,
			ImporterSettings settings, MessageLog log) {
		applySymbolSets(program, baseSpace, map, settings, log, set -> null);
	}

	/**
	 * As {@link #applySymbolSets(Program, AddressSpace, JsonObject, ImporterSettings, MessageLog)},
	 * but {@code veto} may turn off an enabled set for this program: it returns why (logged, and
	 * recorded as not applied so re-analysis agrees), or null to keep it.
	 */
	protected final void applySymbolSets(Program program, AddressSpace baseSpace, JsonObject map,
			ImporterSettings settings, MessageLog log, Function<JsonObject, String> veto) {
		JsonArray symbolSets = map.getAsJsonArray("symbols");
		for (JsonElement se : symbolSets) {
			JsonObject set = se.getAsJsonObject();
			String setName = set.get("set").getAsString();
			// Whether to apply this set is exactly the per-set checkbox value (grm-zlj) --
			// NOT OR-ed with the descriptor default. The checkbox's own default was seeded
			// (in getDefaultOptions) to the descriptor `default:`, so an unattended import
			// applies precisely the descriptor defaults, while a user can turn any set on
			// or off (including unchecking an on-by-default set). The isDefault fallback
			// here only applies if the checkbox is absent, e.g. the map failed to load
			// during getDefaultOptions.
			boolean isDefault = set.has("default") && set.get("default").getAsBoolean();
			boolean enabled = OptionUtils.getOption(symbolOptionName(setName),
				settings.options(), Boolean.valueOf(isDefault));
			String vetoed = enabled ? veto.apply(set) : null;
			if (vetoed != null) {
				log.appendMsg("Symbol set '" + setName + "' not applied: " + vetoed);
				enabled = false;
			}
			// Record the decision (applied or not) so DescriptorAnnotationAnalyzer honours it
			// on re-analysis: import options are not program state (grm-hb6.14).
			DescriptorAnnotationAnalyzer.recordSymbolSetChoice(program, setName, enabled);
			if (!enabled) {
				continue;
			}
			DescriptorApply.applySymbolSet(program, baseSpace, set,
				(name, addr) -> markAsFunction(program, name, addr), log);
		}
	}


	/**
	 * A set's {@code resident:} range as {start, end} inclusive, or null when it declares none:
	 * the memory its operating system occupies while resident (grm-1.10.41).
	 */
	protected static int[] residentRange(JsonObject set) {
		if (!set.has("resident")) {
			return null;
		}
		JsonObject r = set.getAsJsonObject("resident");
		return new int[] { r.get("start").getAsInt(), r.get("end").getAsInt() };
	}

	/** Window-occupant placement targets that actually have PRG bytes to place (grm-z15).
	 *  Lets {@link #load} tell, before it decides to skip banked-window setup, whether the
	 *  skip would silently strand PRG slices that have nowhere else to go. */
	private static List<String> windowOccupantSliceTargets(JsonArray windows,
			Map<String, List<PrgSlice>> slicesByTarget) {
		List<String> result = new ArrayList<>();
		for (JsonElement we : windows) {
			for (JsonElement oe : we.getAsJsonObject().getAsJsonArray("occupants")) {
				String name = oe.getAsJsonObject().get("name").getAsString();
				if (slicesByTarget.containsKey(name) && !result.contains(name)) {
					result.add(name);
				}
			}
		}
		return result;
	}

	/** Descriptor load seam: package-private so a test-only subclass can supply a crafted map
	 *  (bead grm-abg); production resolves the bundled {@link #getMapPath()}. */
	protected JsonObject loadMap() throws IOException {
		return DescriptorResources.loadMap(getMapPath());
	}

	protected final FileDataTypeManager openGdt() throws IOException {
		return DescriptorResources.openGdt(getGdtPath());
	}

	// ------------------------------------------------------------------
	// Descriptor-derived PRG placement (grm-dvx)
	// ------------------------------------------------------------------

	/**
	 * Whether an initialized slice that starts at {@code fileOffset} of the provider is the
	 * image's first block, which is then named plain {@code PRG} rather than {@code PRG_xxxx}.
	 *
	 * @param fileOffset the provider offset the slice's bytes come from
	 * @return whether to name the block {@code PRG}
	 */
	protected boolean namesImageBlockPrg(long fileOffset) {
		return false;
	}

	/**
	 * The occupant that takes program bytes in a window where a write at reset is lost
	 * ({@code write: none}), or null to refuse them. The default refuses: such a program could
	 * not have been loaded with the machine in its reset state.
	 *
	 * @param window the compiled window
	 * @return the name of a RAM occupant, or null
	 */
	protected String placementWhereWritesAreLost(JsonObject window) {
		return null;
	}

	/**
	 * Plans where program bytes land: splits each source span at the boundaries of the
	 * descriptor's RAM targets (RAM regions, {@code prg_placeable} regions, RAM window occupants).
	 * <p>
	 * A window that carries {@code select:} rows (the Apple main/auxiliary RAM case, bead
	 * grm-1.10.4) has several RAM occupants over the same addresses. Only the occupant its
	 * matching row names for <em>write</em> at {@code banking.initial_state} is a target there:
	 * a program loaded by the system lands where the machine writes at reset. A row that does not
	 * name a write occupant writes where it reads; {@code write: none} leaves the window no
	 * target unless {@link #placementWhereWritesAreLost} names one. Windows without {@code select:} rows keep every RAM occupant as a target, so
	 * two such occupants that overlap are still rejected.
	 *
	 * @param map the compiled descriptor
	 * @param spans the program's source spans
	 * @param what the program kind, for diagnostics
	 * @return the placement slices, in span order
	 * @throws IOException if the descriptor has overlapping targets, or an address has no
	 *             single placement target
	 */
	protected final List<PrgSlice> planSlices(JsonObject map, List<SourceSpan> spans, String what)
			throws IOException {
		if (spans.isEmpty()) {
			return List.of();
		}

		List<RamTarget> targets = new ArrayList<>();
		for (JsonElement re : map.getAsJsonArray("regions")) {
			JsonObject region = re.getAsJsonObject();
			String name = region.get("name").getAsString();
			String kind = region.get("kind").getAsString();
			// $0000/$0001 are address-visible 6510 registers, not general RAM, but wrapped
			// PRGs in the wild deliberately place bytes across them on their way to low RAM.
			if (kind.equals("ram") || isAdditionalPrgTarget(region)) {
				targets.add(new RamTarget(name, region.get("start").getAsLong(),
					region.get("end").getAsLong(), kind));
			}
		}
		// grm-z15: mirror load()'s own map.has("windows") guard -- a windows-less descriptor
		// (a shape load() explicitly supports) must plan region slices without an NPE here.
		JsonArray windowArray = map.has("windows") ? map.getAsJsonArray("windows") : new JsonArray();
		int initialState = map.has("banking") && map.getAsJsonObject("banking").has("initial_state")
				? map.getAsJsonObject("banking").get("initial_state").getAsInt() : 0;
		for (JsonElement we : windowArray) {
			JsonObject window = we.getAsJsonObject();
			long start = window.get("start").getAsLong();
			long end = window.get("end").getAsLong();
			List<SelectRows.Row> rows = SelectRows.parse(window);
			String writeOccupant = null;
			String named = null;
			if (!rows.isEmpty()) {
				SelectRows.Row row = SelectRows.resolve(rows, initialState);
				if (row != null) {
					writeOccupant = row.write() != null ? row.write() : row.read();
				}
				if ("none".equals(writeOccupant)) {
					named = placementWhereWritesAreLost(window);
					writeOccupant = named;
				}
			}
			for (JsonElement oe : window.getAsJsonArray("occupants")) {
				JsonObject occupant = oe.getAsJsonObject();
				String occupantName = occupant.get("name").getAsString();
				String kind = occupant.get("kind").getAsString();
				if (occupantName.equals(named) || (kind.equals("ram") &&
					(rows.isEmpty() || occupantName.equals(writeOccupant)))) {
					targets.add(new RamTarget(occupantName, start, end, kind));
				}
			}
		}
		for (int i = 0; i < targets.size(); i++) {
			RamTarget left = targets.get(i);
			for (int j = i + 1; j < targets.size(); j++) {
				RamTarget right = targets.get(j);
				if (left.start() <= right.end() && right.start() <= left.end()) {
					throw new IOException(what + " placement targets " + left.name() + " and " +
						right.name() + " overlap at $" +
						String.format("%04X", Math.max(left.start(), right.start())));
				}
			}
		}

		List<PrgSlice> slices = new ArrayList<>();
		for (SourceSpan span : spans) {
			long cursor = span.start();
			while (cursor <= span.end()) {
				long address = cursor;
				List<RamTarget> matching = targets.stream()
					.filter(t -> address >= t.start() && address <= t.end()).toList();
				if (matching.size() != 1) {
					throw new IOException((what.startsWith("CBM ") ? what.substring(4) : what) +
						" address $" + String.format("%04X", cursor) + " has " + matching.size() +
						" physical placement targets in " + getMapPath());
				}
				RamTarget target = matching.get(0);
				long sliceEnd = Math.min(span.end(), target.end());
				long fileOffset = span.fileOffset() + cursor - span.start();
				slices.add(new PrgSlice(target, cursor, sliceEnd - cursor + 1, fileOffset));
				cursor = sliceEnd + 1;
			}
		}
		return List.copyOf(slices);
	}

	/**
	 * Builds the machine's blocks with the planned program slices carved into their targets:
	 * wraps the provider's bytes for the slices, realizes the always-visible regions and banked
	 * windows (user ROMs included), persists the placement and records the descriptor path.
	 *
	 * @param program the program being loaded
	 * @param provider the program file; its bytes back the carved blocks
	 * @param map the compiled descriptor
	 * @param gdtMgr the register data-type archive, or null
	 * @param romPaths the user-supplied ROMs from {@link #readRomPaths}
	 * @param slices the slices from {@link #planSlices}
	 * @param wrapProvider whether to store the provider's bytes in the program; false when
	 *            nothing is placed
	 * @param log the import log
	 * @return the placed slices in the form {@link #resolvePrgAddress} consumes
	 * @throws IOException if a block cannot be built
	 * @throws CancelledException if the import is cancelled
	 */
	protected final List<LoadedSlice> buildImage(Program program, ByteProvider provider,
			JsonObject map, FileDataTypeManager gdtMgr, Map<String, RomSource> romPaths,
			List<PrgSlice> slices, boolean wrapProvider, MessageLog log)
			throws IOException, CancelledException {
		AddressSpace baseSpace = program.getAddressFactory().getDefaultAddressSpace();
		Map<String, List<PrgSlice>> slicesByTarget = new HashMap<>();
		for (PrgSlice slice : slices) {
			slicesByTarget.computeIfAbsent(slice.target().name(), k -> new ArrayList<>())
				.add(slice);
		}
		// grm-z15: skip wrapping an empty provider in FileBytes for a zero-payload PRG --
		// planning returns no slices for length == 0, so nothing downstream needs
		// prgFileBytes in that case, and an unused FileBytes over a 2-byte file would be
		// a stray reference with no purpose.
		FileBytes prgFileBytes = !wrapProvider ? null
				: MemoryBlockUtils.createFileBytes(program, provider, TaskMonitor.DUMMY);
		Map<String, AddressSpace> placementSpaces = new HashMap<>();

		// --- Always-visible regions ---
		JsonArray regions = map.getAsJsonArray("regions");
		Map<String, JsonObject> regionsByName = new LinkedHashMap<>();
		for (JsonElement re : regions) {
			JsonObject region = re.getAsJsonObject();
			regionsByName.put(region.get("name").getAsString(), region);
		}

		for (JsonObject region : regionsByName.values()) {
			String regionName = region.get("name").getAsString();
			List<PrgSlice> regionSlices = slicesByTarget.get(regionName);
			if (regionSlices != null) {
				createCarvedTarget(program, baseSpace, region, regionName, false, prgFileBytes,
					regionSlices, gdtMgr, placementSpaces, log);
			}
			else {
				createRegionBlock(program, baseSpace, region, romPaths.get(regionName),
					gdtMgr, log);
			}
		}

		realizeBankedWindows(program, baseSpace, map, gdtMgr, romPaths, slicesByTarget,
			prgFileBytes, placementSpaces, log);

		// Keep what was persisted: the entry-point resolution used to re-read and re-parse
		// PRG_SLICES out of Program Info -- JSON this very call had just written from data still
		// live in these locals (grm-hap item 4). That round trip could only lose information.
		// getLoadedSlices stays for callers that legitimately come back to a saved Program
		// later (the analyzers).
		List<LoadedSlice> loadedSlices = persistPrgPlacement(program, slices, placementSpaces);
		program.getOptions(Program.PROGRAM_INFO).setString(
			DescriptorHints.MAP_PATH_PROPERTY, getMapPath());
		return loadedSlices;
	}



	private void createRegionBlock(Program program, AddressSpace baseSpace, JsonObject region,
			RomSource romPath, FileDataTypeManager gdtMgr, MessageLog log) {
		String name = region.get("name").getAsString();
		String kind = region.get("kind").getAsString();
		long start = region.get("start").getAsLong();
		long length = region.get("end").getAsLong() - start + 1;
		if (romPath != null && kind.equals("rom")) {
			MemoryBlock block = createRomBlock(program, name, baseSpace.getAddress(start), length,
				false, romPath, DescriptorMemory.perms(region, kind), log);
			if (block != null) {
				if (region.has("type") && gdtMgr != null) {
					DescriptorApply.applyStructType(program, baseSpace, gdtMgr, region,
						getMapPath(), log);
				}
				return;
			}
		}
		DescriptorMemory.createRegionBlock(program, baseSpace, region, getMapPath(), gdtMgr, log);
	}

	private void createCarvedTarget(Program program, AddressSpace baseSpace, JsonObject region,
			String targetName, boolean overlay, FileBytes fileBytes, List<PrgSlice> slices,
			FileDataTypeManager gdtMgr, Map<String, AddressSpace> placementSpaces, MessageLog log)
			throws IOException {
		AddressSpace targetSpace = createCarvedTarget(program, baseSpace, targetName,
			region.get("start").getAsLong(), region.get("end").getAsLong(),
			region.get("kind").getAsString(),
			region.has("comment") ? region.get("comment").getAsString() : null, region, overlay,
			fileBytes, slices, placementSpaces);
		if (region.has("type") && gdtMgr != null) {
			DescriptorApply.applyStructType(program, targetSpace, gdtMgr, region, getMapPath(), log);
		}
	}

	private AddressSpace createCarvedTarget(Program program, AddressSpace baseSpace,
			String targetName, long targetStart, long targetEnd, String kind, String comment,
			JsonObject permsSource, boolean overlay, FileBytes fileBytes, List<PrgSlice> slices,
			Map<String, AddressSpace> placementSpaces) throws IOException {
		try {
			AddressSpace targetSpace = baseSpace;
			if (overlay) {
				targetSpace = program.getAddressFactory().getAddressSpace(targetName);
				if (targetSpace == null) {
					targetSpace = program.createOverlaySpace(targetName, baseSpace);
				}
			}
			placementSpaces.put(targetName, targetSpace);

			List<PrgSlice> ordered = slices.stream()
				.sorted((a, b) -> Long.compare(a.start(), b.start())).toList();
			long cursor = targetStart;
			for (PrgSlice slice : ordered) {
				if (cursor < slice.start()) {
					createDirectBlock(program, targetSpace, targetName, targetStart,
						cursor, slice.start() - cursor, kind, comment, permsSource, null, 0);
				}
				createDirectBlock(program, targetSpace, targetName, targetStart,
					slice.start(), slice.length(), kind,
					"PRG image bytes at $" + String.format("%04X", slice.start()), permsSource,
					fileBytes, slice.fileOffset());
				cursor = slice.end() + 1;
			}
			if (cursor <= targetEnd) {
				createDirectBlock(program, targetSpace, targetName, targetStart,
					cursor, targetEnd - cursor + 1, kind, comment, permsSource, null, 0);
			}
			return targetSpace;
		}
		catch (Exception e) {
			throw new IOException("Failed to carve PRG bytes into " + targetName + ": " +
				e.getMessage(), e);
		}
	}

	private MemoryBlock createDirectBlock(Program program, AddressSpace space, String targetName,
			long targetStart, long start, long length, String kind, String comment,
			JsonObject permsSource, FileBytes fileBytes, long fileOffset) throws Exception {
		boolean initialized = fileBytes != null;
		String name;
		if (start == targetStart && space.isOverlaySpace()) {
			name = targetName; // preserve the block/space naming contract used by the analyzer
		}
		else if (start == targetStart && kind.equals("io")) {
			name = targetName; // preserve P6510 for register typing and navigation
		}
		else if (initialized && namesImageBlockPrg(fileOffset) && !space.isOverlaySpace()) {
			name = "PRG";
		}
		else {
			name = (initialized ? "PRG" : targetName) + String.format("_%04X", start);
		}

		Memory memory = program.getMemory();
		// An empty ProgramOverlayAddressSpace.getAddress(offset) deliberately falls back to
		// the base space until a block covers that offset. Force the first fragment into the
		// newly-created overlay; subsequent fragments can use the same form safely too.
		Address address = space.isOverlaySpace()
				? space.getAddressInThisSpaceOnly(start) : space.getAddress(start);
		MemoryBlock block = initialized
				? memory.createInitializedBlock(name, address, fileBytes, fileOffset, length, false)
				: memory.createUninitializedBlock(name, address, length, false);
		Perms p = DescriptorMemory.perms(permsSource, kind);
		block.setComment(comment);
		block.setSourceName(initialized ? getMachineId() + "prg" : getMapPath());
		block.setRead(p.readable());
		block.setWrite(p.writable());
		block.setExecute(p.executable());
		DescriptorMemory.markVolatileIfIo(block, kind);
		return block;
	}

	/**
	 * Writes the PRG placement metadata to Program Info and returns the same slices in the
	 * in-memory form {@link #resolvePrgAddress} consumes, so {@code load()} can go on using
	 * them without reading back the JSON it just wrote (grm-hap item 4).
	 */
	static List<LoadedSlice> persistPrgPlacement(Program program,
			List<PrgSlice> slices, Map<String, AddressSpace> placementSpaces) throws IOException {
		JsonArray serialized = new JsonArray();
		List<LoadedSlice> loaded = new ArrayList<>();
		for (PrgSlice slice : slices) {
			AddressSpace space = placementSpaces.get(slice.target().name());
			if (space == null) {
				throw new IOException("No address space was created for PRG target " +
					slice.target().name());
			}
			JsonObject item = new JsonObject();
			item.addProperty("file_offset", slice.fileOffset());
			item.addProperty("length", slice.length());
			item.addProperty("space", space.getName());
			item.addProperty("start", slice.start());
			serialized.add(item);
			// Built from the same four values in the same loop rather than by re-parsing
			// `serialized`, so the returned list cannot drift from what was persisted.
			loaded.add(new LoadedSlice(slice.fileOffset(), slice.length(), space.getName(),
				slice.start()));
		}
		Options info = program.getOptions(Program.PROGRAM_INFO);
		info.setString(PRG_SLICES_PROPERTY, new Gson().toJson(serialized));
		return List.copyOf(loaded);
	}

	/**
	 * PRG placement metadata derived from the persisted slice list rather than stored
	 * beside it (grm-hap item 4). {@code loadAddress} and {@code length} are {@code -1}
	 * when no slices were placed -- a zero-payload PRG, which has no load interval to
	 * describe and nothing for a BASIC walker to read.
	 * <p>
	 * {@code wrapped} reproduces exactly what {@code load()} computes locally before
	 * placement ({@code prgLength > 0x10000 - loadAddr}); the payload runs past $FFFF and
	 * continues in low memory, so the image is not one ascending address interval.
	 *
	 * @param loadAddress the address of the first payload byte, or {@code -1} when unplaced
	 * @param length the total placed payload length, or {@code -1} when unplaced
	 * @param wrapped whether placement continued through address zero after {@code $FFFF}
	 */
	public static record PrgPlacement(long loadAddress, long length, boolean wrapped) {
		static final PrgPlacement NONE = new PrgPlacement(-1, -1, false);

		/**
		 * Tests whether any PRG payload bytes were placed.
		 *
		 * @return whether a load interval is known, i.e. some PRG bytes were actually placed
		 */
		public boolean isPlaced() {
			return loadAddress >= 0 && length >= 0;
		}
	}

	/**
	 * Public so the banktest harness can assert these values the same way the analyzer
	 * derives them, rather than reading a separately-persisted copy that could disagree.
	 *
	 * @param program the imported program containing persisted PRG-slice metadata
	 * @return the placement derived from the persisted slices
	 */
	public static PrgPlacement getPrgPlacement(Program program) {
		return placementOf(getLoadedSlices(program));
	}

	public static PrgPlacement placementOf(List<LoadedSlice> slices) {
		if (slices.isEmpty()) {
			return PrgPlacement.NONE;
		}
		// The load address is where the FIRST payload byte landed, and the payload begins
		// at file offset 2 (past the 2-byte load-address header) -- so it is the start of
		// the lowest-file-offset slice, not the lowest ADDRESS: a wrapping PRG's later
		// slices sit below its load address, having run past $FFFF into low memory.
		LoadedSlice first = slices.get(0);
		long total = 0;
		for (LoadedSlice slice : slices) {
			if (slice.fileOffset() < first.fileOffset()) {
				first = slice;
			}
			total += slice.length();
		}
		return new PrgPlacement(first.start(), total, total > 0x10000 - first.start());
	}

	public static List<LoadedSlice> getLoadedSlices(Program program) {
		Options info = program.getOptions(Program.PROGRAM_INFO);
		String json = info.getString(PRG_SLICES_PROPERTY, "[]");
		try {
			List<LoadedSlice> result = new ArrayList<>();
			for (JsonElement element : JsonParser.parseString(json).getAsJsonArray()) {
				JsonObject item = element.getAsJsonObject();
				result.add(new LoadedSlice(item.get("file_offset").getAsLong(),
					item.get("length").getAsLong(), item.get("space").getAsString(),
					item.get("start").getAsLong()));
			}
			return List.copyOf(result);
		}
		catch (RuntimeException e) {
			return List.of();
		}
	}

	public static Address resolvePrgAddress(Program program, long cpuAddress) {
		return resolvePrgAddress(program, cpuAddress, getLoadedSlices(program));
	}

	public static Address resolvePrgAddress(Program program, long cpuAddress,
			List<LoadedSlice> loadedSlices) {
		long address = cpuAddress & 0xFFFF;
		for (LoadedSlice slice : loadedSlices) {
			if (!slice.contains(address)) {
				continue;
			}
			AddressSpace space = program.getAddressFactory().getAddressSpace(slice.spaceName());
			if (space != null) {
				return space.getAddress(address);
			}
		}
		return null;
	}

	// ------------------------------------------------------------------
	// Banked windows
	// ------------------------------------------------------------------

	private MemoryBlock createWindowOccupant(Program program, AddressSpace baseSpace,
			JsonObject occupant, JsonObject window, boolean isHome, FileDataTypeManager gdtMgr,
			Map<String, RomSource> romPaths, List<PrgSlice> prgSlices, FileBytes prgFileBytes,
			Map<String, AddressSpace> placementSpaces, MessageLog log) {

		String occupantName = occupant.get("name").getAsString();
		String kind = occupant.get("kind").getAsString();
		long start = window.get("start").getAsLong();
		long end = window.get("end").getAsLong();
		long length = end - start + 1;

		if (kind.equals("io")) {
			// The IO occupant is only meaningful when home (CHARIO/IO for POC); its subregions
			// are laid out individually, so there's no single representative block to return.
			if (isHome) {
				DescriptorMemory.createIoSubregions(program, baseSpace, occupant, getMapPath(),
					gdtMgr, log);
			}
			return null;
		}

		boolean isOverlay = !isHome;
		Address startAddr = baseSpace.getAddress(start);
		String comment = occupantName + " (" + kind + ")";
		Perms p = DescriptorMemory.perms(occupant, kind);

		if (prgSlices != null && !prgSlices.isEmpty()) {
			try {
				AddressSpace targetSpace = createCarvedTarget(program, baseSpace, occupantName,
					start, end, kind, comment, occupant, isOverlay, prgFileBytes, prgSlices,
					placementSpaces);
				return program.getMemory().getBlock(targetSpace.getAddress(start));
			}
			catch (IOException e) {
				throw new RuntimeException(e);
			}
		}

		// If this is a ROM occupant the user supplied a dump for, initialize it from that file
		// (bead grm-mbm) instead of leaving it empty -- makes ROM code disassemblable and gives
		// ROM->RAM copies (e.g. CHRGET) a real source. Any failure falls back to uninitialized.
		// A `targets:` slot (slotSize >= 0) names the occupant explicitly, so it needs no
		// `image:` back-link on the occupant.
		RomSource source = romPaths.get(occupantName);
		if (source != null && (occupant.has("image") || source.slotSize() >= 0)) {
			MemoryBlock rom = createRomBlock(program, occupantName, startAddr, length,
				isOverlay, source, p, log);
			if (rom != null) {
				return rom;
			}
		}

		return MemoryBlockUtils.createUninitializedBlock(program, isOverlay, occupantName, startAddr,
			length, comment, getMapPath(), p.readable(), p.writable(), p.executable(), log);
	}

	/** Initialize a ROM occupant block from a user-supplied dump file, mirroring
	 *  the PRG slice FileBytes pattern. Returns null (caller falls back to an
	 *  uninitialized block) if the file is the wrong size or cannot be read. */
	private MemoryBlock createRomBlock(Program program, String name, Address start, long length,
			boolean isOverlay, RomSource source, Perms p, MessageLog log) {
		String path = source.file().path;
		File file = new File(path);
		long expected = source.slotSize() < 0 ? length : source.slotSize();
		// A slot's `accepts:` names other file sizes that hold the image at a base offset.
		Long base = file.length() == expected ? Long.valueOf(0) : source.accepts().get(file.length());
		long offset = source.offset() + (base == null ? 0 : base);
		if (base == null || offset < 0 || offset + length > file.length()) {
			log.appendMsg(name + ": ROM file " + path + " is " + file.length() + " bytes, expected "
				+ expected + (source.accepts().isEmpty() ? "" : " (or " +
					String.join(" or ", source.accepts().keySet().stream()
						.map(String::valueOf).toList()) + ")") +
				"; leaving " + name + " uninitialized");
			return null;
		}
		try {
			FileBytes fileBytes = source.file().bytes;
			if (fileBytes == null) {
				try (FileByteProvider romProvider =
						new FileByteProvider(file, null, AccessMode.READ)) {
					fileBytes =
						MemoryBlockUtils.createFileBytes(program, romProvider, TaskMonitor.DUMMY);
				}
				source.file().bytes = fileBytes;
			}
			return MemoryBlockUtils.createInitializedBlock(program, isOverlay, name, start,
				fileBytes, offset, length, name + " (user-supplied ROM: " + file.getName() + ")",
				DescriptorMemory.STOCK_ROM_SOURCE, p.readable(), p.writable(), p.executable(),
				log);
		}
		catch (Exception e) {
			log.appendMsg(name + ": failed to load ROM " + path + ": " + e.getMessage() +
				"; leaving " + name + " uninitialized");
			return null;
		}
	}

	/**
	 * Bookmarks a place that ran while a disk was booted (category {@value #STAGE_CATEGORY}). If its
	 * code is still there, adds the text as a comment and, when {@code label} is given, the label and a
	 * function.
	 *
	 * @param program the program
	 * @param at where it is
	 * @param text one line about it
	 * @param code the first bytes there when it ran
	 * @param label a name for it, or null
	 * @throws Exception when the listing cannot be changed
	 */
	protected final void markStage(Program program, Address at, String text, byte[] code, String label)
			throws Exception {
		boolean intact = isIntact(program, at, code);
		program.getBookmarkManager().setBookmark(at, BookmarkType.NOTE, STAGE_CATEGORY,
			intact ? text : text + " (since overwritten)");
		if (!intact) {
			return;
		}
		Listing listing = program.getListing();
		String old = listing.getComment(CommentType.PLATE, at);
		if (old == null || !old.contains(text)) {
			listing.setComment(at, CommentType.PLATE, old == null ? text : old + "\n" + text);
		}
		if (label != null && !program.getSymbolTable().hasSymbol(at)) {
			program.getSymbolTable().createLabel(at, label, SourceType.IMPORTED);
			markAsFunction(program, label, at);
		}
	}

	private static boolean isIntact(Program program, Address at, byte[] code)
			throws MemoryAccessException {
		byte[] now = new byte[code.length];
		return program.getMemory().getBytes(at, now) == now.length && Arrays.equals(now, code);
	}

	/** Remember the supplied ROM paths so the next GUI import defaults to them. Skipped in
	 *  headless mode: a command-line import must neither read nor write these preferences. */
	protected final void saveRomPreferences(ImporterSettings settings) {
		if (SystemUtilities.isInHeadlessMode()) {
			return;
		}
		boolean changed = false;
		List<RomSlot> slots;
		try {
			slots = romSlots();
		}
		catch (IOException e) {
			return;
		}
		for (RomSlot slot : slots) {
			String path = OptionUtils.getOption(slot.optionName(), settings.options(), "");
			if (path != null && !path.isBlank()) {
				Preferences.setProperty(slot.prefKey(), path.trim());
				changed = true;
			}
		}
		if (changed) {
			Preferences.store();
		}
	}
}
