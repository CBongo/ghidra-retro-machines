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

import java.util.ArrayList;
import java.util.List;

/**
 * grm-xmd8: the stages an EA boot image (the decrypted kernel, see {@link EaBootImage}) loads next,
 * where they need more than the directory member itself.
 * <p>
 * <b>What the kernel loads.</b> On the C64 the Adventure Construction Set kernel (a Forth system)
 * loads every later stage with the KERNAL: {@code LOAD "<letter>",8,9} for G, B, O, S, R, C, F, P, D
 * and M (the owner's disassembly, acsmain.txt {@code $1F7C}-{@code $22A9}). There is no sector load
 * table as on the Apple (grm-1.10.22): the stages are the disk's directory files, already members.
 * Mail Order Monsters and Racing Destruction Set also load named directory files. The one stage a
 * directory member does not show as the game runs it is ACS's music driver {@code M}: right after
 * loading it, the kernel's Forth word at {@code $22B7} decrypts it in place,
 *
 * <pre>
 *   $444C $8009 !   $8DBB $8009 DO  I @  I 2+ @  XOR  I 2+ !  2 +LOOP
 * </pre>
 *
 * i.e. it stores a seed word at the start and then XORs each word into the next one. This class
 * finds that word in the kernel and the file it applies to, and builds the decrypted file.
 * <p>
 * <b>Why there is no per-game table.</b> The seed, the range and the file letter are all read from
 * the kernel: the word is found by its shape (literal, literal, store, literal, literal, DO, then
 * the XOR body), and the file by the call that precedes it ({@code <letter> LOAD-STK <word>}, as at
 * {@code $2299}). What is fixed is the Forth build: the code-field addresses below are those of the
 * ACS kernel's primitives, so a different Forth build matches nothing and adds nothing.
 * <p>
 * Checked byte for byte against the owner's decrypt-m.pl output (m-dec.bin).
 */
public final class EaKernelStages {

	/** Prefix of the synthetic members: {@code EA_DECRYPTED_M.prg}. */
	public static final String MEMBER_PREFIX = "EA_DECRYPTED_";

	// Code-field addresses of the ACS kernel's Forth words (acsmain.txt).
	private static final int DOCOL = 0x08E2;
	private static final int LIT = 0x08AA;
	private static final int STORE = 0x0C82;
	private static final int FETCH = 0x0C67;
	private static final int DO = 0x09E9;
	private static final int I = 0x0A0F;
	private static final int TWO_PLUS = 0x0D4D;
	private static final int XOR = 0x0AFC;
	private static final int TWO = 0x0DE8;
	private static final int PLUS_LOOP = 0x09B9;

	/** DOCOL, LIT k, LIT a, !, LIT end, LIT a, DO; -1 marks an operand. */
	private static final int[] HEAD = { DOCOL, LIT, -1, LIT, -1, STORE, LIT, -1, LIT, -1, DO };
	/** The loop body after DO: I @ I 2+ @ XOR I 2+ ! 2 +LOOP. */
	private static final int[] BODY =
		{ I, FETCH, I, TWO_PLUS, FETCH, XOR, I, TWO_PLUS, STORE, TWO, PLUS_LOOP };

	private EaKernelStages() {
	}

	/** One decrypt word: seed {@code key} stored at {@code start}, words chained up to {@code end}. */
	record XorWord(int address, int key, int start, int end) {
	}

	/** A decrypt word and the file letter the kernel loads just before calling it. */
	record Stage(char letter, XorWord xor) {
	}

	/** A built member, or the reason a found stage could not be built. */
	@SuppressWarnings("ArrayRecordComponent") // a carrier; never compared or hashed
	public record Outcome(String baseName, byte[] prg, String problem) {
	}

	/**
	 * The decrypted stages for a kernel {@code kernelPrg} (load address first) whose directory
	 * files are {@code members}; empty when the kernel has no such word (every other disk).
	 */
	public static List<Outcome> recover(byte[] kernelPrg, List<D64Image.Member> members) {
		List<Outcome> out = new ArrayList<>();
		for (Stage s : find(kernelPrg)) {
			String base = MEMBER_PREFIX + s.letter();
			byte[] file = null;
			for (D64Image.Member m : members) {
				if (m.kind() == D64Image.Kind.PRG &&
					m.fileName().equalsIgnoreCase(s.letter() + ".prg")) {
					file = m.data();
					break;
				}
			}
			if (file == null) {
				out.add(new Outcome(base, null, "the kernel decrypts file \"" + s.letter() +
					"\" after loading it, but the disk has no such PRG"));
				continue;
			}
			byte[] prg = decrypt(file, s.xor());
			out.add(prg == null
					? new Outcome(base, null, String.format(
						"decrypt range $%04X-$%04X is outside file \"%c\"", s.xor().start(),
						s.xor().end(), s.letter()))
					: new Outcome(base, prg, null));
		}
		return out;
	}

	/** Every decrypt word in the kernel that a {@code <letter> <load word>} call precedes. */
	static List<Stage> find(byte[] kernelPrg) {
		List<Stage> out = new ArrayList<>();
		if (kernelPrg.length < 4) {
			return out;
		}
		int base = word(kernelPrg, 0);
		for (int p = 2; p + 2 * (HEAD.length + BODY.length) <= kernelPrg.length; p++) {
			int[] ops = new int[4];
			if (!matches(kernelPrg, p, HEAD, ops) ||
				!matches(kernelPrg, p + 2 * HEAD.length, BODY, null) || ops[1] != ops[3]) {
				continue;
			}
			int address = base + p - 2;
			XorWord x = new XorWord(address, ops[0], ops[1], ops[2]);
			// The call site: LIT <letter> <load word> <this word>, in some other colon word.
			for (int q = 2; q + 8 <= kernelPrg.length; q++) {
				if (word(kernelPrg, q) == LIT && word(kernelPrg, q + 6) == address) {
					int letter = word(kernelPrg, q + 2);
					if (letter >= 'A' && letter <= 'Z') {
						out.add(new Stage((char) letter, x));
						break;
					}
				}
			}
		}
		return out;
	}

	/**
	 * {@code file} (load address first) with the seed stored and the words chained, as the kernel
	 * does it in memory; null when the range does not lie inside the file.
	 */
	static byte[] decrypt(byte[] file, XorWord x) {
		if (file.length < 2) {
			return null;
		}
		int load = word(file, 0);
		int first = 2 + x.start() - load;
		if (x.start() < load || x.end() <= x.start()) {
			return null;
		}
		// +LOOP runs I in steps of 2 while I < end and writes the word at I + 2.
		int lastI = x.start() + ((x.end() - x.start() - 1) & ~1);
		if (2 + lastI - load + 3 >= file.length) {
			return null;
		}
		byte[] out = file.clone();
		out[first] = (byte) x.key();
		out[first + 1] = (byte) (x.key() >> 8);
		for (int a = x.start(); a < x.end(); a += 2) {
			int o = 2 + a - load;
			out[o + 2] ^= out[o];
			out[o + 3] ^= out[o + 1];
		}
		return out;
	}

	private static boolean matches(byte[] b, int at, int[] pattern, int[] operands) {
		int k = 0;
		for (int i = 0; i < pattern.length; i++) {
			int w = word(b, at + 2 * i);
			if (pattern[i] < 0) {
				operands[k++] = w;
			}
			else if (w != pattern[i]) {
				return false;
			}
		}
		return true;
	}

	private static int word(byte[] b, int at) {
		return (b[at] & 0xff) | (b[at + 1] & 0xff) << 8;
	}
}
