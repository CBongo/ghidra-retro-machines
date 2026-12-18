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
package retromachines.banking.strategy;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;

import retromachines.banking.MechanismState;
import retromachines.flow.MosOperands;
import retromachines.dataflow.PartialByte;
/**
 * The {@code soft-switch} mechanism class (bead grm-1.10.8): the bank state changes because a
 * particular <em>address was accessed</em>, and the byte read or written is irrelevant. This is
 * the opposite of {@link RegisterWriteBankSwitchStrategy}, which recovers the stored value; the
 * Apple IIe/IIc language card ({@code LDA $C083}) and its {@code $C000-$C00B} write-only switches
 * are the shipped users.
 * <p>
 * <b>Params.</b> {@code entries}: a list of {@code { address, access, sets }}, where
 * {@code access} is {@code read}, {@code write} or {@code any} and {@code sets} maps field names
 * (a subset of the mechanism's own {@code sets} fields) to the value 0 or 1 the access deposits.
 * {@link #configure} rejects an unknown field, a bad {@code access}, a value that does not fit
 * its field, and a duplicate address and access pair.
 * <p>
 * <b>Recognition.</b> Only a plain absolute operand counts ({@link MosOperands#plainAbsoluteTarget}).
 * A read is {@code LDA/LDX/LDY/BIT/CMP/CPX/CPY/ADC/SBC/AND/ORA/EOR}; a write is
 * {@code STA/STX/STY/STZ}; {@code INC/DEC/ASL/LSR/ROL/ROR/TSB/TRB} are a read AND a write, so an
 * entry of either access matches them (read entries first, then write entries). {@code JSR},
 * {@code JMP} and the rest never match.
 * <p>
 * <b>Deliberately NOT switches.</b> <em>Indexed forms</em> ({@code LDA $C080,X}): the index is
 * unknown, and slot code uses {@code X=$60} for the disk controller, so treating the base address
 * as a switch would be a constant false positive. v1 ignores every indexed form. A read of a
 * write-only switch is likewise not an entry ({@code LDA $C000} is the keyboard), which is a
 * property of the descriptor's {@code access: write}, not of this class.
 * <p>
 * <b>Single access enables.</b> Real language-card hardware needs two consecutive reads of an odd
 * address before it enables writes. A single access counts as enabling here (the usual idiom is
 * {@code LDA $C083 / LDA $C083}, so the two-read form is just one extra redundant deposit).
 * <p>
 * <b>Engine contracts, and why each default is overridden.</b> There is no stored value, so the
 * value is always {@link ValueStop#RESOLVED} for the fields an entry sets. The outcome echoes the
 * in-state on every other bit (the engine overwrites the whole mechanism field from it), so
 * {@link #cacheable()} stays {@code false}; the result depends on the in-state only as an echo,
 * though, so {@link #effectDependsOnPriorState()} is {@code false} (an unknown never means a
 * missing state bit). {@link #consumesHelperArgument()} is {@code false} and
 * {@link #depositsPerSite()} {@code true}: a helper such as {@code LDA $C083 / LDA $C083 / RTS}
 * takes no argument and each of its sites deposits independently.
 */
public class SoftSwitchBankSwitchStrategy implements BankSwitchStrategy {

	/** One configured soft switch. {@code setMask}/{@code setBits} are field-local. */
	private record Entry(long address, boolean read, boolean write, int setMask, int setBits) {}

	private static final Set<String> READS = Set.of("LDA", "LDX", "LDY", "BIT", "CMP", "CPX",
		"CPY", "ADC", "SBC", "AND", "ORA", "EOR");
	private static final Set<String> WRITES = Set.of("STA", "STX", "STY", "STZ");
	private static final Set<String> READ_WRITES =
		Set.of("INC", "DEC", "ASL", "LSR", "ROL", "ROR", "TSB", "TRB");

	private final List<Entry> entries = new ArrayList<>();

	/** Creates an unconfigured soft-switch strategy. */
	public SoftSwitchBankSwitchStrategy() {
	}

	/** Returns the descriptor strategy identifier. */
	@Override
	public String strategyName() {
		return "soft-switch";
	}

	/** Parses and validates {@code params.entries}. */
	@Override
	public void configure(Program program, JsonObject params, int stateMask) {
		entries.clear();
		JsonObject layout = params.has("_field_layout") ? params.getAsJsonObject("_field_layout")
				: new JsonObject();
		JsonArray list = params.has("entries") ? params.getAsJsonArray("entries") : new JsonArray();
		if (list.isEmpty()) {
			throw new IllegalArgumentException("soft-switch needs a non-empty params.entries");
		}
		Set<String> seen = new HashSet<>();
		for (JsonElement e : list) {
			JsonObject o = e.getAsJsonObject();
			long address = o.get("address").getAsLong();
			String access = o.has("access") ? o.get("access").getAsString() : "any";
			boolean read;
			boolean write;
			switch (access) {
				case "read" -> {
					read = true;
					write = false;
				}
				case "write" -> {
					read = false;
					write = true;
				}
				case "any" -> {
					read = true;
					write = true;
				}
				default -> throw new IllegalArgumentException("soft-switch entry at $" +
					Long.toHexString(address) + ": access must be read, write or any, not '" +
					access + "'");
			}
			if ((read && !seen.add(address + ":r")) || (write && !seen.add(address + ":w"))) {
				throw new IllegalArgumentException("soft-switch: duplicate address and access " +
					"pair for $" + Long.toHexString(address));
			}
			int setMask = 0;
			int setBits = 0;
			JsonObject sets = o.getAsJsonObject("sets");
			if (sets == null || sets.size() == 0) {
				throw new IllegalArgumentException("soft-switch entry at $" +
					Long.toHexString(address) + " sets no field");
			}
			for (Map.Entry<String, JsonElement> s : sets.entrySet()) {
				JsonObject field = layout.has(s.getKey()) ? layout.getAsJsonObject(s.getKey()) : null;
				if (field == null) {
					throw new IllegalArgumentException("soft-switch entry at $" +
						Long.toHexString(address) + " sets unknown field '" + s.getKey() +
						"' (not among the mechanism's own sets)");
				}
				int lsb = field.get("lsb").getAsInt();
				int width = field.get("width").getAsInt();
				long value = s.getValue().getAsLong();
				if (value < 0 || value >= (1L << width)) {
					throw new IllegalArgumentException("soft-switch entry at $" +
						Long.toHexString(address) + ": value " + value + " does not fit field '" +
						s.getKey() + "'");
				}
				int fieldMask = ((1 << width) - 1) << lsb;
				setMask |= fieldMask;
				setBits |= (int) (value << lsb);
			}
			entries.add(new Entry(address, read, write, setMask, setBits));
		}
	}

	/** The access class of {@code instr}: 1 read, 2 write, 3 both, 0 not a data access. */
	private static int accessOf(Instruction instr) {
		String m = instr.getMnemonicString();
		if (READS.contains(m)) {
			return 1;
		}
		if (WRITES.contains(m)) {
			return 2;
		}
		return READ_WRITES.contains(m) ? 3 : 0;
	}

	/** The {@code [mask, bits]} this access deposits, or {@code null} when it is not a switch. */
	private int[] deposit(Instruction instr) {
		int access = accessOf(instr);
		if (access == 0) {
			return null;
		}
		Address target = MosOperands.plainAbsoluteTarget(instr);
		if (target == null) {
			return null; // indexed or indirect: an unknown index is not a switch (see class javadoc)
		}
		long address = target.getOffset();
		int mask = 0;
		int bits = 0;
		boolean matched = false;
		// Read entries first, then write entries: a read-modify-write is a read and then a write.
		for (int pass = 0; pass < 2; pass++) {
			boolean wantRead = pass == 0;
			if (wantRead ? (access & 1) == 0 : (access & 2) == 0) {
				continue;
			}
			for (Entry e : entries) {
				if (e.address() == address && (wantRead ? e.read() : e.write())) {
					mask |= e.setMask();
					bits = (bits & ~e.setMask()) | e.setBits();
					matched = true;
				}
			}
		}
		return matched ? new int[] { mask, bits } : null;
	}

	/** Computes the effect of one soft-switch access, echoing the in-state on every other bit. */
	@Override
	public SwitchOutcome computeSwitchOutcome(Program program, Instruction instr,
			MechanismState inState) {
		int[] d = deposit(instr);
		if (d == null) {
			return null;
		}
		MechanismState value = MechanismState.overwrite(inState,
			MechanismState.fullyKnown(d[0], d[1]), d[0]);
		return SwitchOutcome.deposit(value, d[0]);
	}

	/** An access carries no value, so a helper's deposit never reads the caller's argument. */
	@Override
	public HelperDeposit depositHelperArgument(Program program, Instruction switchSite,
			PartialByte argValue, MechanismState inState, int stateMask) {
		return fixedDeposit(switchSite);
	}

	/** The same deposit, asked for a helper whose site stores no register (an {@code LDA}). */
	@Override
	public HelperDeposit callerIndependentDeposit(Program program, Instruction switchSite) {
		return fixedDeposit(switchSite);
	}

	private HelperDeposit fixedDeposit(Instruction site) {
		int[] d = site == null ? null : deposit(site);
		if (d == null) {
			return new HelperDeposit(0, MechanismState.unknown());
		}
		return new HelperDeposit(d[0], MechanismState.fullyKnown(d[0], d[1]));
	}

	/** No value to recover, so no helper argument to withhold or chase. */
	@Override
	public boolean consumesHelperArgument() {
		return false;
	}

	/** Several soft-switch accesses in one helper are independent deposits, not instalments. */
	@Override
	public boolean depositsPerSite() {
		return true;
	}

	/**
	 * The effect is the in-state with a fixed deposit, so it is never a missing state bit that
	 * makes a site unknown. (Not {@link #cacheable()}: the echo does depend on the in-state.)
	 */
	@Override
	public boolean effectDependsOnPriorState() {
		return false;
	}

	/** See {@link #effectDependsOnPriorState()}. */
	@Override
	public boolean effectDependsOnPriorState(Program program, Instruction site,
			MechanismState siteInState) {
		return false;
	}
}
