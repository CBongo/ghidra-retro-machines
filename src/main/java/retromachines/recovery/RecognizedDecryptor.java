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

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;

import retromachines.cbm.C64DecryptLoopAnalyzer;
/**
 * A decrypt-on-the-fly loop recovered by {@link C64DecryptLoopAnalyzer}. This is the seam
 * between the two recovery tiers: the recognizer produces one of these regardless of key
 * model, and the tier is chosen from {@link #key()} --
 * a {@link KeyModel.Kind#CONSTANT} key is decrypted inline (a pure byte XOR), while a
 * rolling/computed key is handed to the {@link EmulationRecovery} harness with a
 * dirty-watch on {@link #target()}. Both paths converge on the same materialization
 * (a {@code DECRYPTED_xxxx} overlay + provenance), so the front end is shared.
 */
public class RecognizedDecryptor {

	/** How the loop derives the byte it XORs with. */
	public static final class KeyModel {
		/** Which key form the loop uses. */
		public enum Kind {
			/** {@code EOR #imm}: a single constant byte -- decryptable inline, no emulator. */
			CONSTANT,
			/** {@code EOR table,idx}: a rolling per-byte key read from memory -- needs emulation. */
			ROLLING,
			/** Key computed at runtime (chained, arithmetic) -- needs emulation. */
			COMPUTED,
			/** Transform present but not classifiable -- treat as suspect. */
			UNKNOWN;
		}

		private final Kind kind;
		private final int constant;      // valid iff kind == CONSTANT
		private final Address rollingBase; // valid iff kind == ROLLING

		private KeyModel(Kind kind, int constant, Address rollingBase) {
			this.kind = kind;
			this.constant = constant;
			this.rollingBase = rollingBase;
		}

		/** Creates a constant-byte key model.
		 * @param keyByte the key byte; only its low eight bits are used
		 * @return the key model
		 */
		public static KeyModel constant(int keyByte) {
			return new KeyModel(Kind.CONSTANT, keyByte & 0xFF, null);
		}

		/** Creates a rolling-table key model.
		 * @param base address of the rolling key table
		 * @return the key model
		 */
		public static KeyModel rolling(Address base) {
			return new KeyModel(Kind.ROLLING, 0, base);
		}

		/** Creates a key model with no additional key data.
		 * @param kind the key kind
		 * @return the key model
		 */
		public static KeyModel of(Kind kind) {
			return new KeyModel(kind, 0, null);
		}

		/** Returns the form of key used by the decrypt loop.
		 * @return the key kind
		 */
		public Kind kind() {
			return kind;
		}

		/** Returns the constant key byte.
		 * @return the constant key byte
		 */
		public int constant() {
			return constant;
		}

		/** Returns the rolling key table base when the key kind is ROLLING.
		 * @return the rolling key table base
		 */
		public Address rollingBase() {
			return rollingBase;
		}

		@Override
		public String toString() {
			return switch (kind) {
				case CONSTANT -> String.format("CONSTANT($%02X)", constant);
				case ROLLING -> "ROLLING(" + rollingBase + ")";
				default -> kind.name();
			};
		}
	}

	/** How much to trust that this really is a decrypt loop. */
	public enum Confidence {
		/** A later {@code JMP}/{@code JSR} enters the rewritten range -- it is executed as
		 *  code, so recovery is applied automatically. */
		AUTO,
		/** Recognized by shape but nothing was seen to execute the range; recorded as a
		 *  candidate (bookmark only), never rewritten, to avoid mis-"decrypting" an ordinary
		 *  table transform. */
		CANDIDATE;
	}

	private final Address entry;
	private final Address anchor;
	private final AddressRange target;
	private final KeyModel key;
	private final Confidence confidence;
	private final Address jumpInto;
	private final Address codeEntry;
	private final boolean selfPatched;

	/**
	 * Describes one statically recognized in-place decryption loop.
	 *
	 * @param entry      where recovery starts -- the loop's counter-init instruction (so an
	 *                   emulated run seeds the index register), falling back to the loop head
	 * @param target     the in-place range the loop rewrites, {@code [base, base+len)}
	 * @param key        the key model
	 * @param confidence AUTO if the range is executed as code, else CANDIDATE
	 * @param jumpInto   the branch instruction that enters {@code target}, or null
	 */
	public RecognizedDecryptor(Address entry, AddressRange target, KeyModel key,
			Confidence confidence, Address jumpInto) {
		this(entry, entry, target, key, confidence, jumpInto);
	}

	/**
	 * Describes one statically recognized in-place decryption loop whose bookmarks are anchored
	 * apart from its recovery entry (a counter init far from the loop, grm-29ua).
	 *
	 * @param entry      where recovery starts -- the counter-init instruction, so an emulated run
	 *                   seeds the index register
	 * @param anchor     where bookmarks and comments go -- the loop's own load instruction when the
	 *                   init is shared with other loops, otherwise {@code entry}
	 * @param target     the in-place range the loop rewrites, {@code [base, base+len)}
	 * @param key        the key model
	 * @param confidence AUTO if the range is executed as code, else CANDIDATE
	 * @param jumpInto   the branch instruction that enters {@code target}, or null
	 */
	public RecognizedDecryptor(Address entry, Address anchor, AddressRange target, KeyModel key,
			Confidence confidence, Address jumpInto) {
		this(entry, anchor, target, key, confidence, jumpInto, null, false);
	}

	/**
	 * Describes one recognized loop that may fall through into its own range and/or patch its
	 * own back branch (the up-counting form, grm-430b).
	 *
	 * @param entry       where recovery starts
	 * @param anchor      where bookmarks and comments go
	 * @param target      the in-place range the loop rewrites
	 * @param key         the key model
	 * @param confidence  AUTO if the range is executed as code, else CANDIDATE
	 * @param jumpInto    the branch instruction that enters {@code target}, or null
	 * @param codeEntry   the address inside {@code target} that execution falls through into
	 *                    (where the plaintext is disassembled from), or null
	 * @param selfPatched whether the loop's back-branch operand lies inside {@code target}
	 */
	public RecognizedDecryptor(Address entry, Address anchor, AddressRange target, KeyModel key,
			Confidence confidence, Address jumpInto, Address codeEntry, boolean selfPatched) {
		this.entry = entry;
		this.anchor = anchor;
		this.codeEntry = codeEntry;
		this.selfPatched = selfPatched;
		this.target = target;
		this.key = key;
		this.confidence = confidence;
		this.jumpInto = jumpInto;
	}

	/** Returns where execution falls through into the range, or null.
	 * @return the fall-through code entry inside the range
	 */
	public Address codeEntry() {
		return codeEntry;
	}

	/** Returns whether the loop's back-branch operand is inside the rewritten range.
	 * @return true if the loop patches its own back branch
	 */
	public boolean selfPatched() {
		return selfPatched;
	}

	/** Returns the recovery entry address.
	 * @return the recovery entry address
	 */
	public Address entry() {
		return entry;
	}

	/** Returns the address bookmarks and comments for this loop are placed on.
	 * @return the annotation anchor; equals {@link #entry()} unless the counter init is shared
	 */
	public Address anchor() {
		return anchor;
	}

	/** Returns the range rewritten by the loop.
	 * @return the rewritten range
	 */
	public AddressRange target() {
		return target;
	}

	/** Returns the loop's key model.
	 * @return the key model
	 */
	public KeyModel key() {
		return key;
	}

	/** Returns the confidence assigned to the recognition.
	 * @return the recognition confidence
	 */
	public Confidence confidence() {
		return confidence;
	}

	/** Returns the branch instruction entering the target, or null when none was identified.
	 * @return the entering branch address, or null
	 */
	public Address jumpInto() {
		return jumpInto;
	}
}
