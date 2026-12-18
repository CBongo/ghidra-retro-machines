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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.Test;

import ghidra.program.model.data.EnumDataType;
import retromachines.basic.BasicLineRenderer.LineRender;
import retromachines.basic.BasicLineRenderer.Segment;
import retromachines.basic.BasicLineRenderer.SegmentKind;

/**
 * Tier 1 test of {@link BasicLineRenderer}: the segmentation it emits for data typing (grm-td4),
 * i.e. which byte runs of a line become strings, token enums, or plain bytes, and the
 * machine-code entry argument under each dialect's grammar (grm-1.10.30).
 */
public class BasicLineRendererTest {

	private static final EnumDataType PRIMARY = new EnumDataType("T", 1);
	private static final EnumDataType PAGE = new EnumDataType("P", 1);

	/** $99 PRINT, $8f REM, $83 DATA; prefix $ce -> PAGE with selector $02 = POT. */
	private static final BasicTokenLookup LOOKUP = (data, off) -> {
		int b = data[off] & 0xff;
		return switch (b) {
			case 0x99 -> new BasicTokenLookup.Match(1, "PRINT", PRIMARY, null);
			case 0x8f -> new BasicTokenLookup.Match(1, "REM", PRIMARY, null);
			case 0x83 -> new BasicTokenLookup.Match(1, "DATA", PRIMARY, null);
			case 0xce -> off + 1 >= data.length ? new BasicTokenLookup.Match(1, null) : (data[off + 1] == 2
					? new BasicTokenLookup.Match(2, "POT", null, PAGE)
					: new BasicTokenLookup.Match(2, null));
			default -> null;
		};
	};

	private static LineRender render(int... bytes) throws IOException {
		byte[] data = new byte[bytes.length];
		for (int i = 0; i < bytes.length; i++) {
			data[i] = (byte) bytes[i];
		}
		return new BasicLineRenderer(LOOKUP, BasicTextEncoding.PETSCII_UNSHIFTED.renderer(), "SYS",
			false).render(data);
	}

	/** Renders {@code line} with $8c as the entry keyword and $c9 as minus, like Applesoft. */
	private static LineRender renderEntry(boolean signed, String line) throws IOException {
		BasicTokenLookup lookup = (data, off) -> switch (data[off] & 0xff) {
			case 0x8c -> new BasicTokenLookup.Match(1, "CALL", PRIMARY, null);
			case 0xc9 -> new BasicTokenLookup.Match(1, "-", PRIMARY, null);
			default -> null;
		};
		return new BasicLineRenderer(lookup, BasicTextEncoding.ASCII.renderer(), "CALL", signed)
				.render(line.getBytes(StandardCharsets.ISO_8859_1));
	}

	private static void assertEntry(int expected, boolean signed, String line) throws IOException {
		LineRender r = renderEntry(signed, line);
		assertEquals(Integer.valueOf(expected), r.entryTarget());
		assertFalse(r.entryNonLiteral());
	}

	private static void assertNoLiteralEntry(boolean signed, String line) throws IOException {
		LineRender r = renderEntry(signed, line);
		assertNull(r.entryTarget());
		assertTrue(r.entryNonLiteral());
	}

	private static String shape(List<Segment> segs) {
		StringBuilder sb = new StringBuilder();
		for (Segment s : segs) {
			sb.append(s.kind().name().substring(0, 2)).append(s.offset()).append('+').append(s.length())
					.append(' ');
		}
		return sb.toString().trim();
	}

	@Test
	public void tokenThenLiteralThenTextRunsMerge() throws IOException {
		// PRINT"HI";A  -> token, then one merged text run (quote, HI, quote, ;, A)
		LineRender r = render(0x99, 0x22, 'H', 'I', 0x22, ';', 'A');
		assertEquals("TO0+1 TE1+6", shape(r.segments()));
	}

	@Test
	public void remTextIsOneRunEvenWithTokenLookalikes() throws IOException {
		LineRender r = render(0x8f, ' ', 0x99, 'X');
		assertEquals("TO0+1 TE1+3", shape(r.segments()));
		assertEquals(SegmentKind.TOKEN, r.segments().get(0).kind());
		assertEquals(SegmentKind.TEXT, r.segments().get(1).kind());
	}

	@Test
	public void quotedTokenByteStaysText() throws IOException {
		LineRender r = render(0x22, 0x99, 0x22);
		assertEquals(1, r.segments().size());
		assertEquals(SegmentKind.TEXT, r.segments().get(0).kind());
	}

	@Test
	public void prefixPairIsByteThenPageEnum() throws IOException {
		LineRender r = render(0xce, 0x02);
		assertEquals(2, r.segments().size());
		assertEquals(SegmentKind.BYTE, r.segments().get(0).kind());
		assertEquals(SegmentKind.TOKEN, r.segments().get(1).kind());
		assertEquals(PAGE, r.segments().get(1).enumType());
	}

	@Test
	public void unnamedPrefixPairStaysBytes() throws IOException {
		LineRender r = render(0xce, 0x55, ' ');
		assertEquals(SegmentKind.BYTE, r.segments().get(0).kind());
		assertEquals(2, r.segments().get(0).length());
		assertEquals(SegmentKind.TEXT, r.segments().get(1).kind());
	}

	@Test
	public void truncatedPrefixStaysByteNotText() throws IOException {
		// A prefix as the line's last byte has no selector; it is a raw byte, not a text run
		// that would absorb the terminator as a one-glyph string (grm-kmx1).
		LineRender r = render(' ', 0xce);
		assertEquals("TE0+1 BY1+1", shape(r.segments()));
		assertEquals("{$ce}", r.text().substring(1));
	}

	@Test
	public void dataItemsAreTextUntilUnquotedColon() throws IOException {
		// DATA 1:PRINT -> DATA token, text " 1:", PRINT token
		LineRender r = render(0x83, ' ', '1', ':', 0x99);
		assertEquals("TO0+1 TE1+3 TO4+1", shape(r.segments()));
	}

	@Test
	public void emptyLineHasNoSegments() throws IOException {
		assertEquals(0, render().segments().size());
	}

	@Test
	public void signedEntryTakesATokenizedMinus() throws IOException {
		assertEntry(0xFC58, true, "\u008c\u00c9936");
		assertEntry(0xFC58, true, "\u008c \u00c9 936 :\u008c768");
		assertEntry(0xFC58, true, "\u008c-936");
		assertEntry(0x0001, true, "\u008c\u00c965535");
		assertEntry(0x0000, true, "\u008c\u00c90");
		assertEntry(0x0300, true, "\u008c768");
		assertEquals("CALL-936", renderEntry(true, "\u008c\u00c9936").text());
	}

	@Test
	public void unsignedEntryRejectsAMinus() throws IOException {
		assertNoLiteralEntry(false, "\u008c\u00c9936");
		assertNoLiteralEntry(false, "\u008c-936");
	}

	@Test
	public void entryArgumentMustBeA16BitLiteral() throws IOException {
		assertEntry(0, false, "\u008c0");
		assertEntry(0xFFFF, false, "\u008c 65535 ");
		for (String bad : new String[] { "", " ", "65536", "99999999999999999999", "768+1", "A" }) {
			assertNoLiteralEntry(false, "\u008c" + bad);
			assertNoLiteralEntry(true, "\u008c\u00c9" + bad);
		}
	}

	@Test
	public void asciiRendersPrintableBytesAndEscapesTheRest() throws IOException {
		assertEquals("\"{$04}BRUN A{$ff}\"",
			renderEntry(true, "\"\u0004BRUN A\u00ff\"").text());
	}
}
