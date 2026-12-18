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
package retromachines.basic;

import java.util.ArrayList;
import java.util.List;
import java.util.function.IntFunction;

/**
 * Detokenizes one Microsoft BASIC line (beads grm-odt.1, grm-1.10.30): its display text, the
 * segments its bytes divide into for data typing, and the machine-code entry it calls. Everything
 * that varies by dialect comes in through the constructor.
 */
final class BasicLineRenderer {

	/** One line's rendering: the petcat-style text (line number not included), plus the
	 *  machine-code entry state (see {@link #parseEntry}; at most one of the two is set). */
	record LineRender(String text, Integer entryTarget, boolean entryNonLiteral,
			List<Segment> segments) {
	}

	/** What a run of a line's text bytes is, for data typing (grm-td4). */
	enum SegmentKind {
		/** String literal / REM text / DATA text / any other non-token run. */
		TEXT,
		/** One token byte whose {@code enumType} names it. */
		TOKEN,
		/** Bytes that stay plain bytes: a prefix byte, or a prefix pair the enum cannot name. */
		BYTE
	}

	/** A contiguous run of the line's text bytes ({@code offset} is relative to the first
	 *  text byte). {@code enumType} is non-null only for {@link SegmentKind#TOKEN}. */
	record Segment(int offset, int length, SegmentKind kind,
			ghidra.program.model.data.Enum enumType) {
	}

	private static final int NOT_A_LITERAL = -1;

	private final BasicTokenLookup tokenLookup;
	private final IntFunction<String> text;
	private final String entryKeyword;
	private final boolean signedEntry;

	/**
	 * Creates a renderer.
	 *
	 * @param tokenLookup the dialect's tokens, or null to render every byte as text
	 * @param text the display string of one non-token byte
	 * @param entryKeyword the keyword that calls machine code
	 * @param signedEntry whether that keyword's argument may be negative
	 */
	BasicLineRenderer(BasicTokenLookup tokenLookup, IntFunction<String> text, String entryKeyword,
			boolean signedEntry) {
		this.tokenLookup = tokenLookup;
		this.text = text;
		this.entryKeyword = entryKeyword;
		this.signedEntry = signedEntry;
	}

	/** Appends a segment, merging adjacent TEXT runs. */
	private static void addSegment(List<Segment> segs, int offset, int length, SegmentKind kind,
			ghidra.program.model.data.Enum enumType) {
		if (kind == SegmentKind.TEXT && !segs.isEmpty()) {
			Segment last = segs.get(segs.size() - 1);
			if (last.kind() == SegmentKind.TEXT && last.offset() + last.length() == offset) {
				segs.set(segs.size() - 1,
					new Segment(last.offset(), last.length() + length, kind, null));
				return;
			}
		}
		segs.add(new Segment(offset, length, kind, enumType));
	}

	/**
	 * Renders one BASIC line's tokenized text bytes into petcat-style display text, and
	 * (as a side effect of the same single pass) detects the line's first machine-code call.
	 * <p>
	 * State machine: outside quotes and not in a raw tail, a byte &gt;= $80 is looked up as
	 * a descriptor-supplied token; a {@code $22} toggles quote state. Every byte inside
	 * quotes is literal text. {@code REM} makes the remainder of the line literal.
	 * {@code DATA} makes its item text literal only through the next <em>unquoted</em>
	 * colon, after which normal token scanning resumes; quote bytes remain significant in
	 * DATA mode solely to distinguish a literal colon from a statement separator.
	 */
	LineRender render(byte[] data) {
		StringBuilder sb = new StringBuilder();
		List<Segment> segs = new ArrayList<>();
		boolean inQuotes = false;
		boolean afterRem = false;
		boolean afterData = false;
		Integer entryTarget = null;
		boolean entryNonLiteral = false;
		int i = 0;
		int n = data.length;

		while (i < n) {
			int b = data[i] & 0xFF;

			if (afterRem) {
				sb.append(text.apply(b));
				addSegment(segs, i, 1, SegmentKind.TEXT, null);
				i++;
				continue;
			}
			if (afterData) {
				// BASIC leaves DATA item bytes untokenized until an unquoted statement
				// separator. The bytes are literal text, but quotes still protect a colon
				// from ending DATA mode (and are rendered normally themselves).
				boolean dataColon = !inQuotes && b == 0x3a;
				if (b == 0x22) {
					inQuotes = !inQuotes;
				}
				sb.append(text.apply(b));
				addSegment(segs, i, 1, SegmentKind.TEXT, null);
				i++;
				if (dataColon) {
					afterData = false;
				}
				continue;
			}

			if (!inQuotes && b >= 0x80 && tokenLookup != null) {
				BasicTokenLookup.Match m = tokenLookup.lookup(data, i);
				if (m != null) {
					if (m.name() == null) {
						// A configured prefix owns its selector even when that pair is unknown.
						// Keep both bytes raw and do not rescan the selector as a token, quote, or
						// DATA/statement delimiter.
						for (int j = 0; j < m.bytesConsumed(); j++) {
							sb.append(text.apply(data[i + j] & 0xff));
						}
						addSegment(segs, i, m.bytesConsumed(), SegmentKind.BYTE, null);
						i += m.bytesConsumed();
						continue;
					}
					sb.append(m.name());
					if (m.pageEnum() != null) {
						// Prefix byte stays a plain byte; the selector byte is the page enum.
						addSegment(segs, i, 1, SegmentKind.BYTE, null);
						addSegment(segs, i + 1, 1, SegmentKind.TOKEN, m.pageEnum());
					}
					else {
						addSegment(segs, i, m.bytesConsumed(),
							m.tokenEnum() != null ? SegmentKind.TOKEN : SegmentKind.BYTE,
							m.tokenEnum());
					}
					i += m.bytesConsumed();
					if ("REM".equals(m.name())) {
						afterRem = true;
					}
					else if ("DATA".equals(m.name())) {
						afterData = true;
					}
					else if (entryKeyword.equals(m.name()) && entryTarget == null &&
						!entryNonLiteral) {
						int target = parseEntry(data, i);
						if (target == NOT_A_LITERAL) {
							entryNonLiteral = true;
						}
						else {
							entryTarget = target;
						}
					}
					continue;
				}
				// Unassigned token-range byte (e.g. BASIC 2's $CC-$FF) falls through to
				// the raw text render below, escaped like any other byte.
			}

			if (b == 0x22) {
				inQuotes = !inQuotes;
			}
			sb.append(text.apply(b));
			addSegment(segs, i, 1, SegmentKind.TEXT, null);
			i++;
		}

		return new LineRender(sb.toString(), entryTarget, entryNonLiteral, List.copyOf(segs));
	}

	/**
	 * Parses the entry keyword's argument at {@code data[at]}: a decimal literal of at most
	 * 65535, spaces around it, then the end of the line or a colon. In a signed dialect it may
	 * be negative, and then names the address 65536 above it.
	 *
	 * @return the 16-bit address, or {@link #NOT_A_LITERAL}
	 */
	private int parseEntry(byte[] data, int at) {
		int j = skipSpaces(data, at);
		boolean negative = signedEntry && isMinus(data, j);
		if (negative) {
			j = skipSpaces(data, j + 1);
		}
		int value = 0;
		int firstDigit = j;
		while (j < data.length && data[j] >= '0' && data[j] <= '9') {
			value = value * 10 + (data[j] - '0');
			if (value > 0xffff) {
				return NOT_A_LITERAL;
			}
			j++;
		}
		if (j == firstDigit) {
			return NOT_A_LITERAL;
		}
		j = skipSpaces(data, j);
		if (j < data.length && data[j] != ':') {
			return NOT_A_LITERAL;
		}
		return negative ? -value & 0xffff : value;
	}

	/** The tokenizer crunches operators too, so a minus sign is normally a token. */
	private boolean isMinus(byte[] data, int at) {
		if (at >= data.length) {
			return false;
		}
		if (data[at] == '-') {
			return true;
		}
		BasicTokenLookup.Match m = tokenLookup.lookup(data, at);
		return m != null && m.bytesConsumed() == 1 && "-".equals(m.name());
	}

	private static int skipSpaces(byte[] data, int at) {
		int j = at;
		while (j < data.length && data[j] == ' ') {
			j++;
		}
		return j;
	}
}
