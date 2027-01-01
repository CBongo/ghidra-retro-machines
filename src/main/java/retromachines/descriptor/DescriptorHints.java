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

import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.program.model.address.Address;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;
import ghidra.app.util.importer.MessageLog;

import retromachines.banking.BankAnnotationAdapter;
import retromachines.banking.BankDataflowEngine;
import retromachines.banking.BankMirrors;
import retromachines.banking.BankStackBrackets;
import retromachines.banking.BankingHintKind;
import retromachines.banking.BoardBankAnalyzer;
import retromachines.flow.InterruptExitDefault;
import retromachines.banking.LiveBankSets;
import retromachines.nes.NesRomLoader;
import retromachines.banking.SaveRestoreTrampolines;
import retromachines.banking.ShadowCommits;
import retromachines.snes.SnesBusPlausibility;
import retromachines.snes.SnesCanonical;
import retromachines.snes.SnesRomHeader;
import retromachines.snes.SnesRomLoader;
import retromachines.dispatch.SwitchSiteHints;
import retromachines.w65816.W65816DirectPageAnalyzer;
/**
 * Program-info property names a loader publishes for downstream analyzers, and the codecs for
 * the banking-hint values stored under them (placement override, bank-identifying offsets,
 * save cells, bank stacks, paired fields, async entry points, fixed-after-init and resolved
 * initial-state values). Split out of the former {@code DescriptorSupport} (bead grm-rx1i.12).
 * The hint-kind table itself is {@link BankingHintKind}; this class holds the property
 * constants and the typed readers/formatters over it.
 */
public final class DescriptorHints {

	private DescriptorHints() {
	}

	/**
	 * Program-info property where a loader that chose among several board descriptors
	 * (e.g. {@link NesRomLoader} via the iNES mapper registry) records the winning
	 * descriptor's resource path, so downstream analyzers ({@link BoardBankAnalyzer}
	 * subclasses) interpret the program with the same board the loader used.
	 */
	public static final String MAP_PATH_PROPERTY = "Retro Machine Map";

	/**
	 * Program-info property where a loader records a user-supplied bank-placement override:
	 * space-separated {@code window:bank} pairs pinning a mode-varying switchable window
	 * instance to hold PRG bank {@code N}. {@link BoardBankAnalyzer} consults it only where
	 * dataflow did not determine the bank at a reference site (flow always wins when it
	 * knows). Grammar and semantics: {@link #parsePlacementOverride}. Engine-generic
	 * (window -> bank), so the read side lives in the machine-independent analyzer.
	 */
	public static final String PLACEMENT_OVERRIDE_PROPERTY = "Retro Machines.Placement Override";

	/**
	 * Program-info property where a loader records the <em>resolved</em> packed power-on bank
	 * state, as a decimal string (bead {@code grm-y0ml}). Written only when the descriptor's
	 * {@code banking.initial_state} contains at least one image-relative expression
	 * ({@code banking.initial_state_expr} in the {@code .map}), because only then is the
	 * literal in the {@code .map} an incomplete answer.
	 * <p>
	 * <b>Why a property.</b> An image-relative seed ({@code bank_5117: "(image_size >> 13) -
	 * 1"}) cannot be packed at build time -- the image size is a load-time fact -- and the
	 * analyzer side ({@code BoardModel.parse}) has no image size at all. The loader knows it,
	 * so the loader resolves it once and publishes the answer here, exactly as it publishes
	 * {@link #PLACEMENT_OVERRIDE_PROPERTY} and {@link #ASYNC_ENTRY_POINTS_PROPERTY}.
	 * <p>
	 * The read side degrades: a program imported before this property existed (or by a build
	 * without it) simply has no key, and the analyzer falls back to the {@code .map}'s literal
	 * {@code initial_state} -- which is the packed value of the literal fields with every
	 * expression field contributing 0, i.e. bit-for-bit the behaviour that shipped before.
	 */
	public static final String INITIAL_STATE_PROPERTY = "Retro Machines.Initial State";

	/**
	 * Program-info property carrying the layout mode the loader KNEW for this image (bead
	 * {@code grm-ic5}): resolved from the image, or stated by a curated per-game descriptor --
	 * never the power-on default. Absent when the mode was indeterminate.
	 * <p>
	 * <b>Why a property.</b> A known mode makes the loader suppress the other modes' windows and
	 * drop the surviving windows' mode qualifier ({@code W8000_M1_B5} becomes {@code W8000_B5};
	 * see {@code WindowPlanner.planWindows}). The analyzer resolves overlay spaces BY NAME, so it
	 * must plan with the same mode; it cannot re-derive it (the image scan needs the raw PRG, and
	 * the curated hint needs the game-descriptor lookup). An old program with no key plans with
	 * no mode and keeps its qualified names, which is what its blocks are called.
	 */
	public static final String LAYOUT_MODE_PROPERTY = "Retro Machines.Layout Mode";

	/**
	 * Program-info property carrying this program's per-game identity, computed at import from
	 * the image bytes: {@code prg:<64 hex> file:<64 hex>} -- SHA-256 over the cartridge's
	 * program-ROM content only (the primary key; header and trainer excluded, so header rot
	 * does not change it) and SHA-256 over the whole file (the alias key, which is the same
	 * string {@code tools/banktest/realrom/manifest.tsv} pins its rows by).
	 * <p>
	 * Written whether or not any game descriptor matches, because the identity is a fact about
	 * the file rather than a resolution result: a user who later authors an overlay descriptor
	 * reads the key to write off this property. Grammar and semantics:
	 * {@link GameIdentities#parseGameIdentity}. Design: docs/per-game-descriptors-design.md section 2.
	 */
	public static final String GAME_IDENTITY_PROPERTY = "Game Identity";

	/**
	 * The pre-grm-4x8f dotted name of {@link #GAME_IDENTITY_PROPERTY}. Ghidra's About Program view
	 * skips names containing '.', so the property was renamed; programs saved before that still
	 * carry this one. Never written; read only through {@link #programInfoStringOrLegacy}.
	 */
	public static final String LEGACY_GAME_IDENTITY_PROPERTY = "Retro Machines.Game Identity";

	/** Pre-grm-4x8f dotted name of {@link #GAME_DESCRIPTOR_PROPERTY}; read-only, see above. */
	public static final String LEGACY_GAME_DESCRIPTOR_PROPERTY = "Retro Machines.Game Descriptor";

	/**
	 * Display-only decoding of {@link #LAYOUT_MODE_PROPERTY} (bead grm-4x8f), e.g.
	 * {@code "prg_mode = 1: $8000 = PRG[second_last]; ..."}. Undotted so About Program shows it;
	 * written beside the raw property and never read back.
	 */
	public static final String LAYOUT_MODE_DISPLAY_PROPERTY = "Bank Layout Mode";

	/**
	 * Display-only decoding of {@link #INITIAL_STATE_PROPERTY} (bead grm-4x8f), e.g.
	 * {@code "select=0 prg_mode=1 r6=0 r7=1"}. Written beside the raw property, never read back.
	 */
	public static final String INITIAL_STATE_DISPLAY_PROPERTY = "Initial Bank State";

	/**
	 * Display-only SNES mapping chosen by {@link SnesRomLoader}, e.g. {@code "LoROM (FastROM)"},
	 * with a note when the declared map type disagrees with where the header was found.
	 */
	public static final String SNES_MAPPING_PROPERTY = "SNES Mapping";

	/**
	 * The SNES header's chipset byte, recorded by {@link SnesRomLoader} as
	 * {@link SnesRomHeader#chipsetText} gives it, e.g. {@code "0x35 (SA-1)"} (grm-9nxj.67).
	 * {@link SnesBusPlausibility} reads the byte back.
	 */
	public static final String SNES_CHIPSET_PROPERTY = "SNES Chipset";

	/**
	 * Whether the 65816 reference analyzers canonicalize their data references ({@code "Yes"},
	 * the default when absent) or place them as written ({@code "No"}); see
	 * {@link SnesCanonical}. Recorded by {@link SnesRomLoader} from its
	 * {@link SnesRomLoader#OPTION_CANONICAL_REFS} option (grm-9nxj.64).
	 */
	public static final String SNES_CANONICAL_REFS_PROPERTY = "SNES Canonical References";

	/**
	 * Display-only SNES file arrangement chosen by {@link SnesRomLoader}: the layout description
	 * and which option mode (Auto/Off/Force) decided it.
	 */
	public static final String SNES_ROM_LAYOUT_PROPERTY = "SNES ROM Layout";

	/**
	 * A Program Info string property, or null when the program does not carry it. Use this, not
	 * {@code getString(name, "")}: Ghidra's {@code Options.getString(name, default)} REGISTERS the
	 * option with that default, so a bare read would stamp an empty property onto every program
	 * that never had one (grm-hb6.5 tripped exactly this: an empty Game Identity on CBM imports).
	 */
	public static String programInfoString(Program program, String name) {
		ghidra.framework.options.Options info =
			program.getOptions(Program.PROGRAM_INFO);
		return info.contains(name) ? info.getString(name, null) : null;
	}

	/**
	 * Reads {@code name}, falling back to {@code legacyName} when the program does not carry the
	 * new one (programs saved before a rename, grm-4x8f). Neither read registers an option, so a
	 * new program never acquires the legacy name.
	 */
	static String programInfoStringOrLegacy(Program program, String name, String legacyName) {
		String value = programInfoString(program, name);
		return value != null ? value : programInfoString(program, legacyName);
	}

	/** {@link #GAME_IDENTITY_PROPERTY} with the legacy-name fallback; null when neither exists. */
	public static String gameIdentity(Program program) {
		return programInfoStringOrLegacy(program, GAME_IDENTITY_PROPERTY,
			LEGACY_GAME_IDENTITY_PROPERTY);
	}

	/** {@link #GAME_DESCRIPTOR_PROPERTY} with the legacy-name fallback; null when neither exists. */
	public static String gameDescriptorPath(Program program) {
		return programInfoStringOrLegacy(program, GAME_DESCRIPTOR_PROPERTY,
			LEGACY_GAME_DESCRIPTOR_PROPERTY);
	}

	/**
	 * Program-info property where {@link GameDescriptorRegistry#resolve} records the resolved
	 * game descriptor's path, absent when nothing matched -- the title-tier counterpart of
	 * {@link #MAP_PATH_PROPERTY}.
	 * <p>
	 * Written by {@link NesRomLoader#load} (bead {@code grm-hb6.12}, first increment: curated
	 * only, resolved from {@link #GAME_IDENTITY_PROPERTY} over the bundled
	 * {@code machines/games/*.gmap} set). A user-writable overlay directory (bead
	 * {@code grm-hb6.2}) and runtime YAML (bead {@code grm-hb6.3}) remain future work; this
	 * property's value is unaffected by which source eventually resolved it.
	 */
	public static final String GAME_DESCRIPTOR_PROPERTY = "Game Descriptor";

	/**
	 * Program-info property, "true" when the resolved game descriptor asserts
	 * {@code w65816.dp_page_aligned} (bead grm-hb6.31): the 65816 D register's low byte is $00
	 * program-wide. Absent otherwise. Consumed by {@link W65816DirectPageAnalyzer#lowByteZero}.
	 */
	public static final String W65816_DP_PAGE_ALIGNED_PROPERTY = "Retro Machines.65816 DP Page Aligned";

	/**
	 * Program-info property carrying the game descriptor's top-level {@code cell_values} hint
	 * (bead grm-9nxj.41.6): JSON {@code {"source": <descriptor path>, "cells": [{cell, values,
	 * provenance}]}} (provenance for the exporter only, grm-hb6.34),
	 * each entry the claim "RAM cell {@code cell} only ever holds a value in {@code values}"
	 * program-wide. Processor-independent (a byte cell per entry); written by both ROM loaders,
	 * read by {@link #parseCellValues}. Absent when the descriptor states none.
	 */
	public static final String CELL_VALUES_PROPERTY = "Retro Machines.Cell Values";

	/**
	 * Program-info property carrying the game descriptor's top-level {@code pointer_tables} hint
	 * (bead grm-hb6.29): JSON {@code {"source": <descriptor path>, "tables": [{start, block?,
	 * count, stride, width, kind, provenance}]}}. Read by {@code PointerTableAnalyzer}; provenance is
	 * carried for the exporter only (grm-hb6.34).
	 */
	public static final String POINTER_TABLES_PROPERTY = "Retro Machines.Pointer Tables";

	/**
	 * Program-info property carrying the game descriptor's top-level {@code interpreters} hint
	 * (bead grm-m36q.1): JSON {@code {"source": <descriptor path>, "interpreters": [{table, block?,
	 * name?, opcodes?, provenance}]}}. Read by {@code BytecodeInterpreterAnalyzer}.
	 */
	public static final String INTERPRETERS_PROPERTY = "Retro Machines.Interpreters";

	/**
	 * Program-info property listing the entry points a loader knows are reached
	 * <em>asynchronously</em> -- on this hardware family, the 6502 {@code NMI} and {@code IRQ}
	 * vector targets. Space-separated {@link Address#toString()} tokens (space-qualified, so
	 * they round-trip through {@code AddressFactory.getAddress}); absent or empty when the
	 * loader identified none.
	 * <p>
	 * <b>Why this is a property rather than a lookup.</b> {@link BoardBankAnalyzer} seeds every
	 * function entry with {@code banking.initial_state} <em>fully known</em>, which is sound
	 * only for an entry the machine reaches from reset. An interrupt fires from arbitrary
	 * mainline context, so the bank live on entry to its handler is whatever the interrupted
	 * code had -- unknown, not the initial state (bead grm-913). Which entries those are is a
	 * fact about the machine's vector table, which the loader already reads; the analyzer is
	 * machine-independent and must not re-derive it. Matching on the {@code NMI}/{@code IRQ}
	 * label names the loader writes would work today but couples the engine to a symbol string
	 * a user can rename.
	 */
	public static final String ASYNC_ENTRY_POINTS_PROPERTY = "Retro Machines.Async Entry Points";

	/**
	 * Program-info property carrying the resolved game descriptor's
	 * {@code banking.bank_identifying_offsets} hint (bead grm-mej.7) from the loader, which
	 * resolves the descriptor, to {@link BoardBankAnalyzer}, which verifies each entry against
	 * the ROM-byte derivation before it may license anything
	 * ({@code BankMirrors.withMembershipHints}). JSON: {@code {"source": <descriptor path>,
	 * "offsets": [{address, shift, low, provenance}, ...]}}. Absent when the descriptor states
	 * no such hint. Same loader-publishes / analyzer-reads split as
	 * {@link #ASYNC_ENTRY_POINTS_PROPERTY}.
	 */
	public static final String BANK_IDENTIFYING_HINTS_PROPERTY =
		"Retro Machines.Bank Identifying Hints";

	/**
	 * Program-info property carrying the resolved game descriptor's {@code banking.save_cells}
	 * hint (bead grm-mej.9): JSON {@code {"source": <descriptor path>, "cells": [{address,
	 * provenance}, ...]}}. Written by the loader, read at analysis time by
	 * {@link BoardBankAnalyzer} (so re-analysis picks it up) and handed to
	 * {@link SaveRestoreTrampolines}, which treats each cell as surviving a helper's inner call.
	 * Absent when the descriptor states none.
	 */
	public static final String SAVE_CELLS_PROPERTY = "Retro Machines.Save Cells";

	/**
	 * Program-info property carrying the resolved game descriptor's {@code banking.switch_sites}
	 * hint (bead grm-hb6.4): JSON {@code {"source": <descriptor path>, "sites": [{addr,
	 * [block], [entry], [comment], provenance}, ...]}}. Written by the loader, read at analysis
	 * time by {@link BoardBankAnalyzer} and {@link BankDataflowEngine} (see
	 * {@link SwitchSiteHints}). Absent when the descriptor states none.
	 */
	public static final String SWITCH_SITES_PROPERTY = "Retro Machines.Switch Sites";

	/**
	 * Program-info property carrying the game descriptor's {@code banking.bank_stacks} hint
	 * (bead grm-mej.10): JSON {@code {"source": ..., "stacks": [{pointer, slots, provenance}]}}.
	 * Read at analysis time by {@link BoardBankAnalyzer} and handed to {@link BankStackBrackets}.
	 */
	public static final String BANK_STACKS_PROPERTY = "Retro Machines.Bank Stacks";

	/**
	 * Program-info property carrying the game descriptor's {@code banking.shadow_commits} hint
	 * (bead grm-hb6.26): JSON {@code {"source": ..., "commits": [{helper, cell, field,
	 * provenance}]}}. Read at analysis time by {@link BoardBankAnalyzer} and handed to
	 * {@link ShadowCommits}.
	 */
	public static final String SHADOW_COMMITS_PROPERTY = "Retro Machines.Shadow Commits";

	/**
	 * Program-info property carrying the game descriptor's {@code banking.paired_fields} hint
	 * (bead grm-mej.10): JSON {@code {"source": ..., "pairs": [{high, low, offset,
	 * provenance}]}}.
	 */
	public static final String PAIRED_FIELDS_PROPERTY = "Retro Machines.Paired Fields";

	/**
	 * Program-info property carrying the game descriptor's {@code banking.live_bank_sets} hint
	 * (bead grm-5tl.20.5): JSON {@code {"source": ..., "sets": [{field, valueset, [request:
	 * {cell, decode, [idle]}], [applied], provenance}]}}. Read at analysis time by
	 * {@link BoardBankAnalyzer} and handed to {@link LiveBankSets}.
	 */
	public static final String LIVE_BANK_SETS_PROPERTY = "Retro Machines.Live Bank Sets";

	/**
	 * Program-info property carrying the game descriptor's {@code banking.shadow_bits} hint
	 * (bead grm-hsv.14): JSON {@code {"source": ..., "bits": [{cell, mask, value,
	 * provenance}]}}. Read at analysis time by {@code retromachines.dataflow.ShadowBits}, which
	 * checks each entry against the image's stores to the cell before applying it.
	 */
	public static final String SHADOW_BITS_PROPERTY = "Retro Machines.Shadow Bits";

	/**
	 * Program-info property carrying the bit mask (decimal, in the board's packed state layout)
	 * of the state fields a game descriptor's {@code banking.fixed_after_init} hint (bead
	 * grm-mej.12) declares never change after initialization. Written by the loader, which
	 * resolves the descriptor and knows the board's field layout; read by
	 * {@link BankDataflowEngine}, which seeds asynchronous entries with exactly those bits known
	 * at the effective initial value. Absent (or 0) means no hint: async entries stay fully
	 * unknown (grm-913).
	 */
	public static final String FIXED_AFTER_INIT_MASK_PROPERTY = "Retro Machines.Fixed After Init Mask";

	/**
	 * Program-info property carrying the iNES mapper number parsed from the cartridge header
	 * (bead {@code grm-3ppn}): a plain decimal string for an iNES 1.0/archaic header (e.g.
	 * {@code "4"}), or {@code "<mapper> (submapper <n>)"} when the header is NES 2.0, since NES
	 * 2.0 headers carry a submapper number that can select a materially different board variant
	 * under the same mapper number.
	 * <p>
	 * Written by {@link NesRomLoader#load} unconditionally -- a fact about the file, parsed
	 * before board resolution and independent of whether a board descriptor was found for it --
	 * so a rejected or unmapped mapper number is still visible on the (otherwise near-empty)
	 * program for troubleshooting. Recorded because board names are not memorable the way mapper
	 * numbers are; see {@link #BOARD_NAME_PROPERTY} for the human-readable counterpart.
	 * <p>
	 * <b>Deliberately NOT under the {@code "Retro Machines."} prefix</b> the machine-read
	 * properties above use (bead {@code grm-x5g2}). This one and
	 * {@link #BOARD_NAME_PROPERTY} exist to be <em>read by a person</em>, and
	 * {@code ProgramDB.getMetadata()} -- what the About/Info program dialogs display -- skips
	 * every Program Information option whose name contains {@link
	 * ghidra.framework.options.Options#DELIMITER} ("ignore second tier options"). Under the
	 * prefix they were written correctly and never shown.
	 */
	public static final String INES_MAPPER_PROPERTY = "iNES Mapper";

	/**
	 * Program-info property carrying the resolved board descriptor's human name (bead
	 * {@code grm-3ppn}), e.g. {@code "NES MMC3 (iNES mapper 4)"} -- board descriptor {@code .map}
	 * {@code name} fields are conventionally written to already include the mapper number in
	 * parentheses (see any {@code data/machines/nes-*.map}), so this property does not need to
	 * concatenate {@link #INES_MAPPER_PROPERTY} itself to satisfy that half of the request; it
	 * simply publishes the name the board resolved to.
	 * <p>
	 * Written by {@link NesRomLoader#load} only when a board was resolved (unlike
	 * {@link #INES_MAPPER_PROPERTY}, there is no board name to publish when none matched).
	 */
	public static final String BOARD_NAME_PROPERTY = "NES Board";

	/**
	 * Program-info property carrying the layout-mode value the bank analyzer LOCKED (bead
	 * {@code grm-dos9.6}): every mode write reached from reset agreed on it, and no write found
	 * afterwards contradicted it. A plain decimal string, e.g. {@code "2"} for cv3's MMC5 PRG mode 2.
	 * Written by {@link BankAnnotationAdapter#annotateModeLock} while the lock holds and REMOVED
	 * when no lock formed or it was rejected, so a stale value cannot survive a re-analysis.
	 * <p>
	 * Named for people, like {@link #BOARD_NAME_PROPERTY}: no {@code "Retro Machines."} prefix, so
	 * the About/Info program dialogs show it (owner request, 2026-10-11).
	 */
	public static final String DETECTED_PRG_MODE_PROPERTY = "Detected PRG mode";

	/**
	 * Program-info property carrying the interrupt-exit default (bead {@code grm-5tl.23}): the
	 * {@link InterruptExitDefault.Result#describe} text, e.g.
	 * {@code "default: interrupt exit bank=3 (c0f6)"}. A fallback for unknown bank state, never a
	 * fact. Written by the bank analyzer when a default exists and REMOVED otherwise, so a stale
	 * value cannot survive a re-analysis. Before this the default was only logged, and the
	 * real-ROM dump (which reads this property) could not see it at all.
	 * <p>
	 * Named for people, like {@link #DETECTED_PRG_MODE_PROPERTY}.
	 */
	public static final String INTERRUPT_EXIT_DEFAULT_PROPERTY = "Interrupt-exit default";

	/** One {@code window:bank} token: capture group 1 = window name, 2 = bank digits. The
	 *  separator is a colon, not '=': the headless {@code analyzeHeadless.bat} arg parser
	 *  (cmd.exe) splits values on '=', so an '='-based grammar can't be passed on Windows. */
	private static final Pattern PLACEMENT_PAIR = Pattern.compile("([A-Za-z0-9_]+):(\\d+)");

	/**
	 * Parses a placement-override spec -- space-separated {@code window:bank} pairs (e.g.
	 * {@code "W8000:5 WC000:3"}, read as "window W8000 holds PRG bank 5") -- into an
	 * insertion-ordered window-name -> bank map. Blank/null input yields an empty map.
	 * Throws {@link IllegalArgumentException} with a user-facing message on malformed syntax
	 * (bad token shape, out-of-range bank, or a repeated window). Window names and bank
	 * ranges are deliberately NOT validated here -- that needs the board descriptor and is
	 * the loader's job in {@code validateOptions}; this is the shared grammar both the loader
	 * (validate) and analyzer (read) go through.
	 */
	public static Map<String, Integer> parsePlacementOverride(String spec) {
		Map<String, Integer> byWindow = new LinkedHashMap<>();
		if (spec == null || spec.isBlank()) {
			return byWindow;
		}
		for (String token : spec.trim().split("\\s+")) {
			Matcher m = PLACEMENT_PAIR.matcher(token);
			if (!m.matches()) {
				throw new IllegalArgumentException("malformed placement override '" + token +
					"'; expected window:bank (e.g. W8000:5)");
			}
			String window = m.group(1);
			int bank;
			try {
				bank = Integer.parseInt(m.group(2));
			}
			catch (NumberFormatException e) {
				throw new IllegalArgumentException(
					"placement override '" + token + "': bank number out of range");
			}
			if (byWindow.putIfAbsent(window, bank) != null) {
				throw new IllegalArgumentException(
					"placement override names window '" + window + "' more than once");
			}
		}
		return byWindow;
	}

	// ------------------------------------------------------------------
	// Game-descriptor bank-identifying membership hints (bead grm-mej.7)
	// ------------------------------------------------------------------

	/**
	 * The membership hints {@code program}'s loader recorded, or an empty list. A malformed
	 * property, or a malformed entry, is reported through {@code problems} and contributes
	 * nothing -- a hint that cannot be read is a hint that is not applied, never a guess.
	 */
	public static List<BankMirrors.MembershipHint> parseMembershipHints(Program program,
			List<String> problems) {
		return BankingHintKind.BANK_IDENTIFYING_OFFSETS.readOrEmpty(program, problems,
			(o, root) -> {
				String source = root.get("source").getAsString();
				int shift = o.get("shift").getAsInt();
				return new BankMirrors.MembershipHint(o.get("address").getAsLong(), shift,
					o.get("low").getAsInt(), o.has("bias") ? o.get("bias").getAsInt() : 0,
					o.has("modulus_bits") ? o.get("modulus_bits").getAsInt() : shift, source);
			});
	}

	// ------------------------------------------------------------------
	// Game-descriptor save cells (bead grm-mej.9)
	// ------------------------------------------------------------------

	/**
	 * The save-cell addresses {@code program}'s loader recorded (CPU addresses, base space), or
	 * an empty set. A malformed property or entry is reported through {@code problems} and
	 * contributes nothing -- a hint that cannot be read is a hint that is not applied.
	 */
	public static Set<Long> parseSaveCells(Program program, List<String> problems) {
		List<Long> cells = BankingHintKind.SAVE_CELLS.read(program, problems,
			(o, root) -> o.get("address").getAsLong());
		return cells == null ? Set.of() : new java.util.LinkedHashSet<>(cells);
	}

	// ------------------------------------------------------------------
	// Game-descriptor RAM bank stacks and paired fields (bead grm-mej.10)
	// ------------------------------------------------------------------

	/** A RAM bank stack: the pointer cell and the slot-array base, CPU addresses. */
	public record BankStack(long pointer, long slots) {
	}

	/** {@code high} field always equals {@code low} field's bank plus {@code offset}. */
	public record PairedFields(String high, String low, int offset) {
	}

	/**
	 * The {@code source} path recorded in the hint property {@code property}, or null when the
	 * property is absent, blank or unreadable ("" when it carries no source).
	 */
	public static String hintSource(Program program, String property) {
		String spec = programInfoString(program, property);
		if (spec == null || spec.isBlank()) {
			return null;
		}
		try {
			JsonObject root = JsonParser.parseString(spec).getAsJsonObject();
			return root.has("source") ? root.get("source").getAsString() : "";
		}
		catch (RuntimeException e) {
			return null;
		}
	}

	/** The {@link #BANK_IDENTIFYING_HINTS_PROPERTY} value, or null when the descriptor states none. */
	public static String formatMembershipHints(JsonObject gameDescriptor, String source) {
		return BankingHintKind.BANK_IDENTIFYING_OFFSETS.format(gameDescriptor, source);
	}

	/** The {@link #SWITCH_SITES_PROPERTY} value, or null when the descriptor states none. */
	public static String formatSwitchSites(JsonObject gameDescriptor, String source) {
		return BankingHintKind.SWITCH_SITES.format(gameDescriptor, source);
	}

	/** The {@link #SHADOW_COMMITS_PROPERTY} value, or null when the descriptor states none. */
	public static String formatShadowCommits(JsonObject gameDescriptor, String source) {
		return BankingHintKind.SHADOW_COMMITS.format(gameDescriptor, source);
	}

	/** The {@link #LIVE_BANK_SETS_PROPERTY} value, or null when the descriptor states none. */
	public static String formatLiveBankSets(JsonObject gameDescriptor, String source) {
		return BankingHintKind.LIVE_BANK_SETS.format(gameDescriptor, source);
	}

	/** The recorded bank stacks, or empty; malformed input is reported and contributes nothing. */
	public static List<BankStack> parseBankStacks(Program program, List<String> problems) {
		return BankingHintKind.BANK_STACKS.readOrEmpty(program, problems,
			(o, root) -> new BankStack(o.get("pointer").getAsLong(), o.get("slots").getAsLong()));
	}

	/** The recorded field pairings, or empty; malformed input is reported and ignored. */
	public static List<PairedFields> parsePairedFields(Program program, List<String> problems) {
		return BankingHintKind.PAIRED_FIELDS.readOrEmpty(program, problems,
			(o, root) -> new PairedFields(o.get("high").getAsString(), o.get("low").getAsString(),
				o.get("offset").getAsInt()));
	}

	// ------------------------------------------------------------------
	// Game-descriptor per-cell value sets (bead grm-9nxj.41.6)
	// ------------------------------------------------------------------

	/**
	 * The {@link #CELL_VALUES_PROPERTY} value for {@code gameDescriptor}, or null when it states
	 * no {@code cell_values}.
	 */
	static String formatCellValues(JsonObject gameDescriptor, String source) {
		if (gameDescriptor == null || !gameDescriptor.has("cell_values") ||
			!gameDescriptor.get("cell_values").isJsonArray()) {
			return null;
		}
		com.google.gson.JsonArray cells = new com.google.gson.JsonArray();
		for (JsonElement el : gameDescriptor.getAsJsonArray("cell_values")) {
			JsonObject in = el.getAsJsonObject();
			JsonObject out = new JsonObject();
			out.add("cell", in.get("cell"));
			out.add("values", in.get("values").deepCopy());
			if (in.has("provenance")) {
				out.add("provenance", in.get("provenance")); // for export (grm-hb6.34)
			}
			cells.add(out);
		}
		JsonObject root = new JsonObject();
		root.addProperty("source", source);
		root.add("cells", cells);
		return root.toString();
	}

	/** Publishes {@code cell_values} when the resolved descriptor carries it. Both ROM loaders call this. */
	public static void publishCellValues(Options info, GameDescriptorRegistry.GameDescriptor gd,
			MessageLog log) {
		String hints = formatCellValues(gd.doc(), gd.gmapPath());
		if (hints != null) {
			info.setString(CELL_VALUES_PROPERTY, hints);
			log.appendMsg("game descriptor " + gd.gmapPath() +
				" asserts per-cell value sets (cell_values)");
		}
	}

	/**
	 * The recorded per-cell value sets, cell address (offset) to the values that cell may hold, or
	 * an empty map. A malformed property or entry is reported through {@code problems} and
	 * contributes nothing -- a hint that cannot be read is a hint that is not applied.
	 */
	public static Map<Long, Set<Integer>> parseCellValues(Program program, List<String> problems) {
		return parseCellValues(programInfoString(program, CELL_VALUES_PROPERTY), problems);
	}

	/** {@link #parseCellValues(Program, List)} over the property text itself (pure; for tests). */
	public static Map<Long, Set<Integer>> parseCellValues(String spec, List<String> problems) {
		Map<Long, Set<Integer>> out = new HashMap<>();
		if (spec == null || spec.isBlank()) {
			return out;
		}
		try {
			JsonObject root = JsonParser.parseString(spec).getAsJsonObject();
			for (JsonElement el : root.getAsJsonArray("cells")) {
				JsonObject o = el.getAsJsonObject();
				Set<Integer> values = new java.util.TreeSet<>();
				for (JsonElement v : o.getAsJsonArray("values")) {
					int b = v.getAsInt();
					if (b < 0 || b > 255) {
						throw new IllegalArgumentException("value " + b + " is not a byte");
					}
					values.add(b);
				}
				if (values.isEmpty()) {
					throw new IllegalArgumentException("a cell with no values");
				}
				out.put(o.get("cell").getAsLong(), values);
			}
		}
		catch (RuntimeException e) {
			problems.add(CELL_VALUES_PROPERTY + " is malformed (" + e.getMessage() +
				"); no cell_values hint applied");
			return new HashMap<>();
		}
		return out;
	}

	// ------------------------------------------------------------------
	// Game-descriptor code-pointer tables (bead grm-hb6.29)
	// ------------------------------------------------------------------

	/** One {@code pointer_tables} entry: {@code count} words at {@code start + i*stride}. */
	public record PointerTable(long start, String block, int count, int stride, int width,
			String kind) {
	}

	/** The {@link #POINTER_TABLES_PROPERTY} value for {@code gameDescriptor}, or null when none. */
	public static String formatPointerTables(JsonObject gameDescriptor, String source) {
		if (gameDescriptor == null || !gameDescriptor.has("pointer_tables") ||
			!gameDescriptor.get("pointer_tables").isJsonArray()) {
			return null;
		}
		com.google.gson.JsonArray tables = new com.google.gson.JsonArray();
		for (JsonElement el : gameDescriptor.getAsJsonArray("pointer_tables")) {
			JsonObject in = el.getAsJsonObject();
			JsonObject out = new JsonObject();
			for (String k : new String[] { "start", "block", "count", "stride", "width", "kind",
				"provenance" }) {
				if (in.has(k)) {
					out.add(k, in.get(k).deepCopy());
				}
			}
			tables.add(out);
		}
		JsonObject root = new JsonObject();
		root.addProperty("source", source);
		root.add("tables", tables);
		return root.toString();
	}

	/** Publishes {@code pointer_tables} when the resolved descriptor carries it. Both ROM loaders call this. */
	public static void publishPointerTables(Options info, GameDescriptorRegistry.GameDescriptor gd,
			MessageLog log) {
		String hints = formatPointerTables(gd.doc(), gd.gmapPath());
		if (hints != null) {
			info.setString(POINTER_TABLES_PROPERTY, hints);
			log.appendMsg("game descriptor " + gd.gmapPath() +
				" asserts code-pointer tables (pointer_tables)");
		}
	}

	/** The recorded pointer tables, or empty; malformed input is reported and ignored. */
	public static List<PointerTable> parsePointerTables(Program program, List<String> problems) {
		return parsePointerTables(programInfoString(program, POINTER_TABLES_PROPERTY), problems);
	}

	/** {@link #parsePointerTables(Program, List)} over the property text itself (pure; for tests). */
	public static List<PointerTable> parsePointerTables(String spec, List<String> problems) {
		List<PointerTable> out = new java.util.ArrayList<>();
		if (spec == null || spec.isBlank()) {
			return out;
		}
		try {
			JsonObject root = JsonParser.parseString(spec).getAsJsonObject();
			for (JsonElement el : root.getAsJsonArray("tables")) {
				JsonObject o = el.getAsJsonObject();
				int count = o.get("count").getAsInt();
				int width = o.get("width").getAsInt();
				int stride = o.has("stride") ? o.get("stride").getAsInt() : width;
				if (count < 1 || width != 2 || stride < width) {
					throw new IllegalArgumentException("bad count/width/stride");
				}
				out.add(new PointerTable(o.get("start").getAsLong(),
					o.has("block") ? o.get("block").getAsString() : null, count, stride, width,
					o.get("kind").getAsString()));
			}
		}
		catch (RuntimeException e) {
			problems.add(POINTER_TABLES_PROPERTY + " is malformed (" + e.getMessage() +
				"); no pointer_tables hint applied");
			return new java.util.ArrayList<>();
		}
		return out;
	}

	// ------------------------------------------------------------------
	// Names and lengths of bytecode opcodes (bead grm-m36q.1)
	// ------------------------------------------------------------------

	/**
	 * What a descriptor states about one opcode.
	 *
	 * @param name its name, or null
	 * @param length its length in bytes, or 0 when not stated
	 * @param operands operand names by offset from the opcode
	 */
	public record StatedOpcode(String name, int length, Map<Integer, String> operands) {}

	/**
	 * One {@code interpreters} entry.
	 *
	 * @param table the offset of the first byte of the dispatch table
	 * @param block the block the table is in, or null for the base space
	 * @param name the interpreter's name, or null
	 * @param opcodes what is stated, by opcode
	 * @param other the name of a stream byte that does not go through the table, or null
	 * @param streams where streams start
	 * @param voice the state it keeps for each voice, or null
	 * @param home the bank fields that have their initial value whenever it runs
	 */
	public record StatedInterpreter(long table, String block, String name,
			Map<Integer, StatedOpcode> opcodes, String other, List<StatedStreams> streams,
			StatedVoice voice, List<String> home) {}

	/**
	 * The state that an interpreter keeps for each voice or object.
	 *
	 * @param start the address of the first voice's block, or -1
	 * @param size the size of a block, or 0
	 * @param count the number of voices, or 0
	 * @param fields the fields, by offset in a block or, for arrays, by address
	 */
	public record StatedVoice(int start, int size, int count, Map<Integer, StatedField> fields) {}

	/**
	 * A field of that state.
	 *
	 * @param name its name
	 * @param size 1 or 2 bytes, or 0 when that is not stated
	 */
	public record StatedField(String name, int size) {}

	/**
	 * Where one stream starts, or a table of words that lead to several.
	 *
	 * @param at the stream's first byte, or the table's
	 * @param count the number of words, or 0 when {@code at} is a stream
	 * @param block the block they are in, or null for that of the interpreter's table
	 * @param name a name for the streams
	 * @param fields when not empty, the words lead to records, and these are the names of the
	 *            stream addresses in one, by offset
	 */
	public record StatedStreams(long at, int count, String block, String name,
			Map<Integer, String> fields) {}

	/**
	 * Formats the {@link #INTERPRETERS_PROPERTY} value.
	 *
	 * @param gameDescriptor the compiled descriptor, or null
	 * @param source where it came from
	 * @return the value, or null when the descriptor has no such hint
	 */
	public static String formatInterpreters(JsonObject gameDescriptor, String source) {
		if (gameDescriptor == null || !gameDescriptor.has("interpreters") ||
			!gameDescriptor.get("interpreters").isJsonArray()) {
			return null;
		}
		JsonObject root = new JsonObject();
		root.addProperty("source", source);
		root.add("interpreters", gameDescriptor.get("interpreters").deepCopy());
		return root.toString();
	}

	/**
	 * Publishes {@code interpreters} when the resolved descriptor carries it.
	 *
	 * @param info the program-info options
	 * @param gd the descriptor
	 * @param log the import log
	 */
	public static void publishInterpreters(Options info, GameDescriptorRegistry.GameDescriptor gd,
			MessageLog log) {
		String hints = formatInterpreters(gd.doc(), gd.gmapPath());
		if (hints != null) {
			info.setString(INTERPRETERS_PROPERTY, hints);
			log.appendMsg("game descriptor " + gd.gmapPath() +
				" names bytecode opcodes (interpreters)");
		}
	}

	/**
	 * Reads the recorded interpreters; malformed input is reported and ignored.
	 *
	 * @param program the program
	 * @param problems receives a message when the property cannot be read
	 * @return the entries, perhaps none
	 */
	public static List<StatedInterpreter> parseInterpreters(Program program,
			List<String> problems) {
		String spec = programInfoString(program, INTERPRETERS_PROPERTY);
		List<StatedInterpreter> out = new java.util.ArrayList<>();
		if (spec == null || spec.isBlank()) {
			return out;
		}
		try {
			JsonObject root = JsonParser.parseString(spec).getAsJsonObject();
			for (JsonElement el : root.getAsJsonArray("interpreters")) {
				JsonObject o = el.getAsJsonObject();
				Map<Integer, StatedOpcode> opcodes = new HashMap<>();
				if (o.has("opcodes")) {
					for (JsonElement code : o.getAsJsonArray("opcodes")) {
						JsonObject c = code.getAsJsonObject();
						Map<Integer, String> operands = new HashMap<>();
						if (c.has("operands")) {
							for (JsonElement operand : c.getAsJsonArray("operands")) {
								JsonObject p = operand.getAsJsonObject();
								operands.put(p.get("offset").getAsInt(),
									p.get("name").getAsString());
							}
						}
						StatedOpcode stated = new StatedOpcode(stringOrNull(c, "name"),
							c.has("length") ? c.get("length").getAsInt() : 0, operands);
						int first = c.get("opcode").getAsInt();
						int last = c.has("last") ? c.get("last").getAsInt() : first;
						for (int n = first; n <= last; n++) {
							opcodes.put(n, stated);
						}
					}
				}
				out.add(new StatedInterpreter(o.get("table").getAsLong(), stringOrNull(o, "block"),
					stringOrNull(o, "name"), opcodes, stringOrNull(o, "other"),
					streams(o.getAsJsonArray("streams")), voice(o.getAsJsonObject("voice")),
					strings(o.getAsJsonArray("home"))));
			}
		}
		catch (RuntimeException e) {
			problems.add(INTERPRETERS_PROPERTY + " is malformed (" + e.getMessage() +
				"); no interpreters hint applied");
			return new java.util.ArrayList<>();
		}
		return out;
	}

	private static StatedVoice voice(JsonObject in) {
		if (in == null) {
			return null;
		}
		Map<Integer, StatedField> fields = new java.util.TreeMap<>();
		if (in.has("fields")) {
			for (JsonElement field : in.getAsJsonArray("fields")) {
				JsonObject f = field.getAsJsonObject();
				fields.put(f.get("offset").getAsInt(),
					new StatedField(f.get("name").getAsString(), intOr(f, "size", 0)));
			}
		}
		return new StatedVoice(intOr(in, "start", -1), intOr(in, "size", 0),
			intOr(in, "count", 0), fields);
	}

	private static int intOr(JsonObject o, String key, int otherwise) {
		return o.has(key) ? o.get(key).getAsInt() : otherwise;
	}

	private static List<StatedStreams> streams(JsonArray in) {
		List<StatedStreams> out = new java.util.ArrayList<>();
		if (in == null) {
			return out;
		}
		for (JsonElement el : in) {
			JsonObject s = el.getAsJsonObject();
			Map<Integer, String> fields = new java.util.TreeMap<>();
			if (s.has("fields")) {
				for (JsonElement field : s.getAsJsonArray("fields")) {
					JsonObject f = field.getAsJsonObject();
					fields.put(f.get("offset").getAsInt(), f.get("name").getAsString());
				}
			}
			boolean table = s.has("table");
			out.add(new StatedStreams(s.get(table ? "table" : "start").getAsLong(),
				table ? s.get("count").getAsInt() : 0, stringOrNull(s, "block"),
				s.get("name").getAsString(), fields));
		}
		return out;
	}

	private static List<String> strings(JsonArray in) {
		List<String> out = new java.util.ArrayList<>();
		if (in != null) {
			in.forEach(e -> out.add(e.getAsString()));
		}
		return out;
	}

	private static String stringOrNull(JsonObject o, String key) {
		return o.has(key) ? o.get(key).getAsString() : null;
	}

	// ------------------------------------------------------------------
	// Asynchronous entry points (bead grm-913)
	// ------------------------------------------------------------------

	/**
	 * Renders {@code addrs} as the {@link #ASYNC_ENTRY_POINTS_PROPERTY} value. Order is the
	 * caller's; duplicates are the caller's problem (the read side is a set, so they are
	 * harmless).
	 */
	public static String formatAsyncEntryPoints(Collection<Address> addrs) {
		return addrs.stream().map(Address::toString).collect(Collectors.joining(" "));
	}

	/**
	 * The addresses {@code program}'s loader recorded as asynchronously reached, or an empty
	 * set when the property is absent, blank, or naming something this program's address
	 * factory cannot resolve.
	 * <p>
	 * Unresolvable tokens are skipped rather than raised: this property is an optimization of
	 * soundness, not a correctness precondition, and a program whose blocks moved since import
	 * must still analyze. Skipping costs the weakened seed for that one entry -- the exact
	 * behavior of every program written before this property existed.
	 */
	public static Set<Address> parseAsyncEntryPoints(Program program) {
		String spec = program.getOptions(Program.PROGRAM_INFO)
				.getString(ASYNC_ENTRY_POINTS_PROPERTY, null);
		Set<Address> addrs = new LinkedHashSet<>();
		if (spec == null || spec.isBlank()) {
			return addrs;
		}
		for (String token : spec.trim().split("\\s+")) {
			Address addr = program.getAddressFactory().getAddress(token);
			if (addr != null) {
				addrs.add(addr);
			}
		}
		return addrs;
	}

	/**
	 * The mask the loader published in {@link #FIXED_AFTER_INIT_MASK_PROPERTY}, or 0 when the
	 * property is absent, blank, or not a number (ignored, not raised: 0 is the pre-hint
	 * behaviour).
	 */
	public static int readFixedAfterInitMask(Program program) {
		String value = program.getOptions(Program.PROGRAM_INFO)
				.getString(FIXED_AFTER_INIT_MASK_PROPERTY, null);
		if (value == null || value.isBlank()) {
			return 0;
		}
		try {
			return Integer.parseInt(value.trim());
		}
		catch (NumberFormatException e) {
			return 0;
		}
	}

	/**
	 * The resolved packed power-on state a loader published in
	 * {@link #INITIAL_STATE_PROPERTY}, or null when the property is absent, blank, or not a
	 * number (a hand-edited value is ignored, not raised -- the caller's fallback is the
	 * descriptor's own literal, which is always available).
	 */
	public static Integer readResolvedInitialState(Program program) {
		return readIntProperty(program, INITIAL_STATE_PROPERTY);
	}

	/**
	 * The layout mode a loader published in {@link #LAYOUT_MODE_PROPERTY}, or null when absent,
	 * blank, or not a number (null plans every mode, matching a program imported before the
	 * property existed).
	 */
	public static Integer readLayoutMode(Program program) {
		return readIntProperty(program, LAYOUT_MODE_PROPERTY);
	}

	private static Integer readIntProperty(Program program, String name) {
		String value = program.getOptions(Program.PROGRAM_INFO).getString(name, null);
		if (value == null || value.isBlank()) {
			return null;
		}
		try {
			return Integer.valueOf(value.trim());
		}
		catch (NumberFormatException e) {
			return null;
		}
	}
}
