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
package retromachines.banking;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;

import ghidra.app.util.importer.MessageLog;

import retromachines.support.AnalyzerLog;
import retromachines.dataflow.BitField;
import retromachines.descriptor.DescriptorExpressions;
import retromachines.descriptor.DescriptorHints;
import retromachines.flow.InterruptExitDefault;
import retromachines.nes.NesRomLoader;
import retromachines.dispatch.SelectRows;
/**
 * The immutable, phase-independent board model parsed out of a machine descriptor, together
 * with the small shapes it is built from ({@link FieldSpec}, {@link WindowModel},
 * {@link ComputedWindowModel}, {@link ModeWindowModel} and friends).
 *
 * <p>Extracted verbatim from {@code BoardBankAnalyzer}'s "Descriptor model" section without
 * behavior change (bead grm-ft8, from QR-12), so the analyzer's orchestration and dataflow
 * code no longer has to carry the descriptor's data model as well. The types are gathered as
 * nested members of one holder rather than split across seven files because they exist only
 * as parts of a single parse product -- {@link BoardModel#parse} builds all of them in one
 * pass -- and several ({@link Bounded}, {@link OccupantModel}) are three-line shapes that
 * would be noise as standalone compilation units. They stay package-private: nothing outside
 * this package uses them, and {@link FieldSpec} in particular is exposed only far enough for
 * {@code FieldSpecKnownTest} to reach it.
 */
public final class BoardDescriptorModel {

	private BoardDescriptorModel() {
	}

	/**
	 * One {@code banking.state} field: its name and its {@link BitField} position within the
	 * packed state. Fields pack LSB-first in declaration order (mirrors
	 * {@code MapCompiler.packState} at build time). The loader side
	 * ({@link BoardStateFields#parseStateFields}) uses this same record; until grm-ze06.4 it
	 * had its own {@code StateField} whose {@code mask()} meant the UNPOSITIONED width mask.
	 * Package-private, and it must stay that way: {@link BoardBankAnalyzer} consumes it
	 * throughout, and {@code FieldSpecKnownTest} exercises {@link #fullyKnownIn} directly
	 * without standing up an analyzer. (Before the grm-ft8 extraction this javadoc read
	 * "nothing outside this class uses it", which was true while the record was nested in
	 * {@code BoardBankAnalyzer} and is not any more.)
	 */
	public record FieldSpec(String name, BitField pos) {

		public FieldSpec(String name, int lsb, int width) {
			this(name, new BitField(lsb, width));
		}

		public int lsb() {
			return pos.lsb();
		}

		public int width() {
			return pos.width();
		}

		/** The field's width as a mask at bit 0 -- see {@link BitField#widthMask}. */
		int widthMask() {
			return pos.widthMask();
		}

		/** The field's bits in the packed state -- see {@link BitField#positionedMask}. */
		public int positionedMask() {
			return pos.positionedMask();
		}

		/**
		 * True when dataflow pinned EVERY bit of this field in {@code state}. Knowledge of a
		 * field is all-or-nothing: {@link #valueIn} on a partially known field silently fills
		 * the unknown bits from the board's initial state, so a caller that treats "some bit
		 * known" as knowledge manufactures a bank number nothing actually pinned (grm-v6o).
		 * Note the two forms coincide for a single-bit field, which is what let the wrong test
		 * survive; prefer this method over open-coding either one.
		 */
		public boolean fullyKnownIn(BankState state) {
			return (state.knownMask() & positionedMask()) == positionedMask();
		}

		public int valueIn(int state) {
			return pos.extract(state);
		}

		/** This field's value as packed into the loader's {@code long} {@code packedState}. */
		public long valueIn(long packedState) {
			return pos.extract(packedState);
		}
	}

	/**
	 * A board's {@code banking.bank_wrap} policy (bead {@code grm-p25h}): how a recovered bank
	 * number wider than the cartridge decodes is truncated to a bank the image really has. Null
	 * on every board that does not declare the key, which means nothing is ever wrapped.
	 * <p>
	 * <b>Two forms, and the difference between them is epistemic, not cosmetic.</b>
	 * <ul>
	 * <li>{@link #IMAGE} ({@code bank_wrap: image}) DERIVES the mask from the banks the loader
	 * actually realized for the window. Derivation is inference, so it carries the self-guard
	 * described on {@link BankAnnotationAdapter#canonicalBank}: it applies only when the
	 * realized set is exactly {@code {0 .. n-1}} with {@code n} a power of two, and declines
	 * otherwise rather than guessing.</li>
	 * <li>An explicit mask ({@code bank_wrap: 0x1F}) is a STATED HARDWARE FACT -- how many PRG
	 * address lines the cartridge wires -- not an inference, so it is NOT subject to that guard
	 * and applies unconditionally. That is the entire point of offering it: it is the escape
	 * hatch for wiring the image size does not predict, and a guard would defeat it.</li>
	 * </ul>
	 * Either way the raw recovered value stays visible in the annotation; a declared mask must
	 * never silently erase what the cartridge actually wrote.
	 */
	record BankWrap(boolean fromImage, int mask) {

		/** {@code bank_wrap: image} -- derive the mask, with the guard. */
		static final BankWrap IMAGE = new BankWrap(true, 0);

		/** {@code bank_wrap: <int>} -- an explicit, unconditional {@code & mask}. */
		static BankWrap ofMask(int mask) {
			return new BankWrap(false, mask);
		}
	}

	record OccupantModel(String name, String kind, String onWrite) {}

	/** See {@link BoardModel#occupantRow}. Static so the parser can use it before the board exists. */
	static Map<String, String> occupantRow(Map<String, WindowModel> windows,
			Map<Integer, Map<String, String>> table, int effective) {
		Map<String, String> tableRow = table.get(effective);
		boolean anySelect = false;
		boolean anyTable = false;
		for (WindowModel w : windows.values()) {
			if (w.hasSelect()) {
				anySelect = true;
			}
			else {
				anyTable = true;
			}
		}
		if (!anySelect) {
			return tableRow;
		}
		if (anyTable && tableRow == null) {
			return null;
		}
		Map<String, String> out = new LinkedHashMap<>();
		for (WindowModel w : windows.values()) {
			if (w.hasSelect()) {
				SelectRows.Row r = SelectRows.resolve(w.select(), effective);
				if (r != null) {
					out.put(w.name(), r.read());
				}
			}
			else if (tableRow != null && tableRow.containsKey(w.name())) {
				out.put(w.name(), tableRow.get(w.name()));
			}
		}
		return out;
	}

	/** An address window with an inclusive {@code [start, end]} offset range in base space. */
	interface Bounded {
		long start();

		long end();
	}

	record WindowModel(String name, long start, long end,
			Map<String, OccupantModel> occupants,
			List<SelectRows.Row> select) implements Bounded {

		/** A table window: assigned by the global {@code banking.states} rows, no select rows. */
		WindowModel(String name, long start, long end, Map<String, OccupantModel> occupants) {
			this(name, start, end, occupants, List.of());
		}

		/** True when this window carries its own {@code select:} rows (bead grm-1.10.23). */
		boolean hasSelect() {
			return !select.isEmpty();
		}
	}

	/** A computed window driven by a single state field; per-bank overlays are named
	 *  {@code <name>_B<fieldValue>} by the loader, home bank in base space. */
	record ComputedWindowModel(String name, long start, long end, FieldSpec field,
			String onWrite, long decodedMask) implements Bounded {

		/** Injective window: every field bit is decoded. */
		ComputedWindowModel(String name, long start, long end, FieldSpec field, String onWrite) {
			this(name, start, end, field, onWrite, fullMask(field));
		}

		/** Field value to the lowest value selecting the same image (grm-5dgx). */
		int canonical(int fieldValue) {
			return fieldValue & (int) decodedMask;
		}

		/** True when dataflow pinned every DECODED bit of the field (grm-5dgx): the bank is
		 *  known even if bits the window ignores are not. */
		boolean decodedKnownIn(BankState state) {
			return decodedKnown(field, decodedMask, state);
		}
	}

	static boolean decodedKnown(FieldSpec field, long decodedMask, BankState state) {
		int positioned = (int) decodedMask << field.lsb();
		return (state.knownMask() & positioned) == positioned;
	}

	/** All-ones mask of {@code field}'s width (every bit decoded); full for a null field. */
	static long fullMask(FieldSpec field) {
		return field == null ? 0 : (1L << field.width()) - 1;
	}

	/**
	 * One {@code (windowName, modeValue)} instance out of {@code memory.layouts[]}
	 * (bead grm-qvi): {@code bankField} is null for a mode-varying <em>fixed</em> window
	 * instance (a constant {@code maps:} expr under this mode -- the loader's non-home
	 * layout instances become {@code <name>_M<mode>} overlays), non-null for a
	 * <em>switchable</em> instance (a single-field {@code maps:} expr -- the loader's
	 * per-bank instances become {@code <name>_M<mode>_B<bank>} overlays). Mirrors
	 * {@link NesRomLoader}'s realizeVaryingWindows fixed-vs-switchable test
	 * ({@code referencedFields(expr).isEmpty()}), so the analyzer and loader agree on
	 * which instances are fixed without re-deriving it differently.
	 */
	record ModeWindowModel(String name, long start, long end, int modeValue,
			FieldSpec bankField, String onWrite, long decodedMask) {

		/** Injective (or fixed) instance: every bank-field bit is decoded. */
		ModeWindowModel(String name, long start, long end, int modeValue, FieldSpec bankField,
				String onWrite) {
			this(name, start, end, modeValue, bankField, onWrite, fullMask(bankField));
		}

		/** Bank field value to the lowest value selecting the same image (grm-5dgx). */
		int canonical(int fieldValue) {
			return fieldValue & (int) decodedMask;
		}

		/** True when dataflow pinned every DECODED bit of the bank field (grm-5dgx). */
		boolean decodedKnownIn(BankState state) {
			return decodedKnown(bankField, decodedMask, state);
		}
	}

	/**
	 * A window whose {@code maps:} expression is constant (no state field): the descriptor pins
	 * one bank into it (bead grm-hsv.8). {@code modeValue} is null for a mode-invariant window,
	 * else the layout mode it belongs to. {@code expr} is the raw {@code maps:} text
	 * ({@code last}, {@code second_last}, a literal), evaluated against an image size by
	 * {@link BankAnnotationAdapter#descriptorFixedBanks}.
	 */
	record FixedWindowModel(String name, long start, long end, Integer modeValue, String expr) {}

	/** Everything phase-independent parsed out of the descriptor. */
	public record BoardModel(int mask, int initialState, List<String> stateBitNames,
			List<FieldSpec> fieldSpecs, Map<String, WindowModel> windows,
			Map<String, ComputedWindowModel> computedWindows,
			Map<Integer, Map<String, String>> occupantByWindowForState,
			Map<String, String> homeOccupantByWindow, FieldSpec modeField, int homeModeValue,
			List<ModeWindowModel> modeWindows, BankWrap bankWrap,
			List<FixedWindowModel> fixedWindows,
			InterruptExitDefault.Result interruptDefault) {

		/**
		 * Board with no interrupt-exit default (everything the parser and hand-built test boards
		 * produce): the fallback for unknown bits is {@code initial_state} alone.
		 */
		BoardModel(int mask, int initialState, List<String> stateBitNames,
				List<FieldSpec> fieldSpecs, Map<String, WindowModel> windows,
				Map<String, ComputedWindowModel> computedWindows,
				Map<Integer, Map<String, String>> occupantByWindowForState,
				Map<String, String> homeOccupantByWindow, FieldSpec modeField, int homeModeValue,
				List<ModeWindowModel> modeWindows, BankWrap bankWrap,
				List<FixedWindowModel> fixedWindows) {
			this(mask, initialState, stateBitNames, fieldSpecs, windows, computedWindows,
				occupantByWindowForState, homeOccupantByWindow, modeField, homeModeValue,
				modeWindows, bankWrap, fixedWindows, InterruptExitDefault.Result.NONE);
		}

		/**
		 * This board with the interrupt-exit default (bead grm-5tl.21) attached. Everything
		 * else -- notably {@code initialState}, which still states the power-on value -- is
		 * unchanged.
		 */
		public BoardModel withInterruptDefault(InterruptExitDefault.Result def) {
			return new BoardModel(mask, initialState, stateBitNames, fieldSpecs, windows,
				computedWindows, occupantByWindowForState, homeOccupantByWindow, modeField,
				homeModeValue, modeWindows, bankWrap, fixedWindows,
				def == null ? InterruptExitDefault.Result.NONE : def);
		}

		/**
		 * The state assumed for bits dataflow leaves UNKNOWN: {@code initialState} with the
		 * fields an interrupt handler's constant exit defaults overwritten (bead grm-5tl.21).
		 * Use this, never {@link #initialState}, wherever the question is "what do we assume
		 * where we know nothing"; {@code initialState} answers "what does the board power up
		 * holding". {@link #effective} is the one place that applies it.
		 */
		int fallbackState() {
			return interruptDefault.apply(initialState);
		}

		/** {@link BankState#effective} against {@link #fallbackState}. */
		public int effective(BankState state, int stateMask) {
			return state.effective(fallbackState(), stateMask);
		}

		/** Board without fixed-window declarations (hand-built boards in tests). */
		BoardModel(int mask, int initialState, List<String> stateBitNames,
				List<FieldSpec> fieldSpecs, Map<String, WindowModel> windows,
				Map<String, ComputedWindowModel> computedWindows,
				Map<Integer, Map<String, String>> occupantByWindowForState,
				Map<String, String> homeOccupantByWindow, FieldSpec modeField, int homeModeValue,
				List<ModeWindowModel> modeWindows, BankWrap bankWrap) {
			this(mask, initialState, stateBitNames, fieldSpecs, windows, computedWindows,
				occupantByWindowForState, homeOccupantByWindow, modeField, homeModeValue,
				modeWindows, bankWrap, List.of());
		}

		/**
		 * The occupant name per enumerated window under {@code effective}: the global
		 * {@code banking.states} row for table windows, merged with the matching {@code select:}
		 * row's read occupant for select windows (bead grm-1.10.23). Null when a table window has
		 * no row for this state. A board with no select window gets the global row itself, so
		 * it is exactly what {@code occupantByWindowForState().get(effective)} always returned.
		 */
		Map<String, String> occupantRow(int effective) {
			return BoardDescriptorModel.occupantRow(windows, occupantByWindowForState, effective);
		}

		/** The select row of {@code window} matching {@code effective}, or null (table window). */
		SelectRows.Row selectRow(WindowModel window, int effective) {
			return SelectRows.resolve(window.select(), effective);
		}

		/** True when any window carries its own {@code select:} rows (Apple II style boards). */
		boolean hasSelectWindows() {
			for (WindowModel w : windows.values()) {
				if (w.hasSelect()) {
					return true;
				}
			}
			return false;
		}

		/**
		 * Where WRITES to {@code window} land when its read occupant is {@code readOccupant}: the
		 * matching select row's own {@code write} (the string {@code none} = writes vanish), else
		 * the read occupant's {@code on_write}, else the read occupant itself. The one write-side
		 * lookup: reference retargeting and the bank comment both call it (grm-1.10.38).
		 */
		String writeOccupant(WindowModel window, String readOccupant, int effective) {
			SelectRows.Row row = selectRow(window, effective);
			if (row != null && row.write() != null) {
				return row.write();
			}
			OccupantModel occupant = readOccupant == null ? null : window.occupants().get(readOccupant);
			return occupant != null && occupant.onWrite() != null ? occupant.onWrite() : readOccupant;
		}

		/**
		 * The state bits that decide {@code window}'s occupant: the whole board mask for a table
		 * window (its row is keyed by the whole state), only the bits its rows mention for a select
		 * window.
		 */
		int decidingMask(WindowModel window) {
			return window.hasSelect() ? SelectRows.unionMask(window.select()) : mask;
		}

		/** The {@code banking.bank_wrap} spelling of {@link BankWrap#IMAGE}. */
		static final String BANK_WRAP_IMAGE = "image";

		/**
		 * The {@code banking.state} field named {@code name}, or null. MapCompiler rejects a
		 * field declared twice, so first match and last match are the same field.
		 */
		public FieldSpec field(String name) {
			return BoardStateFields.findField(fieldSpecs, name);
		}

		/**
		 * One banked window as the bank-field loops see it: its name, its
		 * {@link BankAnnotationAdapter#modeBankKey bankUniverse key}, and the field that selects
		 * its bank. {@code mode} is the mode-varying instance, null for a mode-invariant
		 * computed window.
		 */
		record BankedWindow(String name, String universeKey, FieldSpec field,
				ModeWindowModel mode) {}

		/**
		 * Every window that maps by a bank field: the computed windows first, then the
		 * mode-varying instances that declare a bank field, each group in descriptor order.
		 * Windows with no field (a fixed mode instance) are left out. Built per call; the
		 * inputs are record components, so the view cannot go stale.
		 */
		List<BankedWindow> bankedWindows() {
			List<BankedWindow> banked = new ArrayList<>();
			for (ComputedWindowModel w : computedWindows.values()) {
				if (w.field() != null) {
					banked.add(new BankedWindow(w.name(), w.name(), w.field(), null));
				}
			}
			for (ModeWindowModel w : modeWindows) {
				if (w.bankField() != null) {
					banked.add(new BankedWindow(w.name(),
						BankAnnotationAdapter.modeBankKey(w.name(), w.modeValue()), w.bankField(), w));
				}
			}
			return banked;
		}

		/**
		 * Parses the {@code banking} and {@code windows} sections of a board descriptor into
		 * a {@link BoardModel}. Returns {@code null} when a required section is missing or
		 * inconsistent, in which case the caller should skip bank-state analysis (but this is
		 * not an error -- callers should treat a {@code null} result like the other "skip"
		 * paths in {@code added()}, not like an {@link IOException}).
		 */
		public static BoardModel parse(JsonObject map, MessageLog log, String source,
				String mapPath) {
			return parse(map, log, source, mapPath, null);
		}

		/**
		 * {@link #parse(JsonObject, MessageLog, String, String)} with the loader's
		 * <em>resolved</em> power-on state (bead {@code grm-y0ml}), which wins over the
		 * descriptor's compiled literal when non-null.
		 * <p>
		 * A descriptor may seed a state field with an image-relative expression
		 * ({@code banking.initial_state_expr}, e.g. MMC5's "the last 8 KiB bank of this
		 * cartridge"). That cannot be packed at build time and cannot be resolved here either:
		 * this method sees only the {@code .map}, never an image size. The loader resolves it
		 * at import and publishes the answer in
		 * {@link DescriptorHints#INITIAL_STATE_PROPERTY}; {@code resolved} is that value.
		 * Null -- the ordinary case, and the only case for every descriptor without an
		 * expression, plus any program imported before this existed -- keeps the compiled
		 * literal.
		 */
		public static BoardModel parse(JsonObject map, MessageLog log, String source, String mapPath,
				Integer resolved) {
			return parse(map, log, source, mapPath, resolved, null);
		}

		/**
		 * {@link #parse(JsonObject, MessageLog, String, String, Integer)} with the layout mode
		 * the loader KNEW for this image ({@link DescriptorHints#LAYOUT_MODE_PROPERTY}, bead
		 * {@code grm-ic5}). It must be the loader's own value: it decides which windows exist and
		 * whether their overlays carry a mode qualifier, and this model finds those overlay
		 * spaces by name. Null plans every mode.
		 */
		public static BoardModel parse(JsonObject map, MessageLog log, String source, String mapPath,
				Integer resolved, Integer liveMode) {
			JsonObject banking = map.getAsJsonObject("banking");
			if (banking == null || !banking.has("mechanisms")) {
				log.appendMsg(source, "banking.mechanisms missing from " + mapPath +
					"; skipping bank-state analysis");
				return null;
			}
			if (!banking.has("initial_state")) {
				log.appendMsg(source, "banking.initial_state missing from " + mapPath +
					"; skipping bank-state analysis");
				return null;
			}

			int initialState = banking.get("initial_state").getAsInt();
			if (resolved != null && resolved != initialState) {
				// Routine NOTE, not a warning: it reports that the resolution machinery worked.
				// Msg only (grm-a2i1) -- see AnalyzerLog on why anything in the MessageLog is a
				// warning by construction. Not deduplicated: parse runs once per BoardModel
				// build, and a per-program suppression cache would be stale state for a line
				// that now costs nothing but a log row.
				AnalyzerLog.info(BoardDescriptorModel.class, source,
					"using the loader's image-resolved banking.initial_state " +
						resolved + " (the compiled literal in " + mapPath + " is " +
						initialState + "; see banking.initial_state_expr)");
				initialState = resolved;
			}

			// The tracked-bit mask, per-bit annotation names, and field layout come from the
			// banking.state field tuple (LSB first; multi-bit fields expand to name.0, ...).
			List<String> stateBitNames = new ArrayList<>();
			List<FieldSpec> fieldSpecs = BoardStateFields.parseStateFields(map);
			for (FieldSpec spec : fieldSpecs) {
				if (spec.width() == 1) {
					stateBitNames.add(spec.name());
				}
				else {
					for (int i = 0; i < spec.width(); i++) {
						stateBitNames.add(spec.name() + "." + i);
					}
				}
			}
			int mask = (1 << stateBitNames.size()) - 1;

			// --- Parse windows: enumerated occupants (C64-style, raw JSON -- PlannedWindow
			// does not carry occupants) come straight off memory.windows[]; computed maps:
			// windows (mode-invariant and mode-varying alike) are driven off the normalized
			// WindowPlanner.planWindows() plan so this engine and NesRomLoader agree on
			// what a window's instances are without re-walking memory.layouts[] separately.
			Map<String, WindowModel> windowsByName = new LinkedHashMap<>();
			JsonArray windows = map.has("windows") ? map.getAsJsonArray("windows") : new JsonArray();
			for (JsonElement we : windows) {
				JsonObject window = we.getAsJsonObject();
				if (!window.has("occupants")) {
					continue; // computed (maps:) windows are handled via the plan below
				}
				String name = window.get("name").getAsString();
				long start = window.get("start").getAsLong();
				long end = window.get("end").getAsLong();
				Map<String, OccupantModel> occupants = new LinkedHashMap<>();
				for (JsonElement oe : window.getAsJsonArray("occupants")) {
					JsonObject occ = oe.getAsJsonObject();
					String occName = occ.get("name").getAsString();
					String kind = occ.get("kind").getAsString();
					String onWrite = occ.has("on_write") ? occ.get("on_write").getAsString() : null;
					occupants.put(occName, new OccupantModel(occName, kind, onWrite));
				}
				windowsByName.put(name, new WindowModel(name, start, end, occupants,
					SelectRows.parse(window)));
			}

			WindowPlanner.LayoutPlan plan = WindowPlanner.planWindows(map, log, mapPath, liveMode);

			Map<String, ComputedWindowModel> computedByName = new LinkedHashMap<>();
			List<FixedWindowModel> fixedWindows = new ArrayList<>();
			for (WindowPlanner.PlannedWindow pw : plan.invariant()) {
				if (pw.expr() == null) {
					continue; // enumerated occupant window, already handled above
				}
				Set<String> fields = DescriptorExpressions.referencedFields(pw.expr());
				if (fields.isEmpty()) {
					fixedWindows.add(new FixedWindowModel(pw.name(), pw.start(), pw.end(), null,
						pw.expr()));
					continue; // fixed window -- placed by the loader, never retargeted
				}
				if (fields.size() > 1) {
					log.appendMsg(source, "computed window '" + pw.name() + "' uses " + fields +
						"; multi-field windows are not supported yet -- not retargeting it");
					continue;
				}
				String fieldName = fields.iterator().next();
				FieldSpec fieldSpec = BoardStateFields.findField(fieldSpecs, fieldName);
				if (fieldSpec == null) {
					log.appendMsg(source, "computed window '" + pw.name() +
						"' references unknown state field '" + fieldName + "'; skipping it");
					continue;
				}
				computedByName.put(pw.name(),
					new ComputedWindowModel(pw.name(), pw.start(), pw.end(), fieldSpec, pw.onWrite(),
						DescriptorExpressions.decodedMask(pw.expr(), pw.length(), fieldSpec.name(),
							fieldSpec.width())));
			}

			// --- Mode-varying windows (memory.layouts[]) ---
			FieldSpec modeField = null;
			int homeModeValue = 0;
			List<ModeWindowModel> modeWindows = new ArrayList<>();
			if (plan.modeField() != null) {
				modeField = BoardStateFields.findField(fieldSpecs, plan.modeField());
				if (modeField == null) {
					log.appendMsg(source, "memory.layouts[] mode field '" + plan.modeField() +
						"' not found in banking.state; skipping mode-varying windows");
				}
				else {
					homeModeValue = modeField.valueIn(initialState);
					for (WindowPlanner.PlannedWindow pw : plan.varying()) {
						if (pw.expr() == null) {
							log.appendMsg(source, "Window '" + pw.name() +
								"' has enumerated occupants; not supported for mode-varying windows");
							continue;
						}
						Set<String> exprFields = DescriptorExpressions.referencedFields(pw.expr());
						FieldSpec bankField = null;
						if (!exprFields.isEmpty()) {
							if (exprFields.size() > 1) {
								log.appendMsg(source, "mode-varying window '" + pw.name() + "' (mode " +
									plan.modeField() + "=" + pw.modeValue() + ") uses " + exprFields +
									"; multi-field windows are not supported -- skipping that instance");
								continue;
							}
							String fieldName = exprFields.iterator().next();
							bankField = BoardStateFields.findField(fieldSpecs, fieldName);
							if (bankField == null) {
								log.appendMsg(source, "mode-varying window '" + pw.name() + "' (mode " +
									plan.modeField() + "=" + pw.modeValue() +
									") references unknown state field '" + fieldName +
									"'; skipping that instance");
								continue;
							}
						}
						if (bankField == null) {
							fixedWindows.add(new FixedWindowModel(pw.name(), pw.start(), pw.end(),
								pw.modeValue(), pw.expr()));
						}
						modeWindows.add(new ModeWindowModel(pw.name(), pw.start(), pw.end(),
							pw.modeValue(), bankField, pw.onWrite(),
							bankField == null ? 0
									: DescriptorExpressions.decodedMask(pw.expr(), pw.length(),
										bankField.name(), bankField.width())));
					}
				}
			}

			Map<Integer, Map<String, String>> occupantByWindowForState = new LinkedHashMap<>();
			if (banking.has("states")) {
				for (JsonElement se : banking.getAsJsonArray("states")) {
					JsonObject state = se.getAsJsonObject();
					int value = state.get("value").getAsInt();
					Map<String, String> row = new LinkedHashMap<>();
					for (String windowName : windowsByName.keySet()) {
						if (state.has(windowName)) {
							row.put(windowName, state.get(windowName).getAsString());
						}
					}
					occupantByWindowForState.put(value, row);
				}
			}

			Map<String, String> homeOccupantByWindow =
				BoardDescriptorModel.occupantRow(windowsByName, occupantByWindowForState, initialState);
			if (!windowsByName.isEmpty() && homeOccupantByWindow == null) {
				log.appendMsg(source, "banking.initial_state " + initialState +
					" not found in banking.states; skipping bank-state analysis");
				return null;
			}

			// banking.bank_wrap (bead grm-p25h): an optional, per-board declaration that this
			// board's hardware truncates a bank number to the banks the image really has.
			// Absent -> null -> nothing is ever canonicalized, which is every board but MMC5.
			// An unrecognized policy is refused here rather than half-applied; MapCompiler
			// already rejects it at build time, so this only guards a hand-edited .map.
			BankWrap bankWrap = null;
			if (banking.has("bank_wrap")) {
				JsonPrimitive declared = banking.get("bank_wrap").getAsJsonPrimitive();
				if (declared.isNumber()) {
					// An explicit mask is a stated fact, taken as given -- MapCompiler already
					// checked it is a contiguous low run that fits the fields (see BankWrap).
					bankWrap = BankWrap.ofMask(declared.getAsInt());
				}
				else if (BANK_WRAP_IMAGE.equals(declared.getAsString())) {
					bankWrap = BankWrap.IMAGE;
				}
				else {
					log.appendMsg(source, "banking.bank_wrap '" + declared.getAsString() + "' in " +
						mapPath + " is not a recognized policy (expected '" + BANK_WRAP_IMAGE +
						"' or an integer mask); bank numbers will not be wrapped");
				}
			}

			return new BoardModel(mask, initialState, stateBitNames, fieldSpecs, windowsByName,
				computedByName, occupantByWindowForState, homeOccupantByWindow, modeField,
				homeModeValue, modeWindows, bankWrap, fixedWindows);
		}
	}
}
