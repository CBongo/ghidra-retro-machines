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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

/**
 * Pure-logic tests of {@link FarCallStubRun} (bead grm-m06g), on bytes lifted from Super Dodge
 * Ball's fixed bank ($FF08 is its bank select; stubs at $FB1B..).
 */
public class FarCallStubRunTest {

	private static final int SEL = 0xff08;

	/** A 64 KiB image with {@code bytes} placed at {@code at}. */
	private static final class Image implements FarCallStubRun.Mem {
		final int[] b = new int[0x10000];

		Image() {
			java.util.Arrays.fill(b, 0xea);
		}

		Image put(int at, int... bytes) {
			System.arraycopy(bytes, 0, b, at, bytes.length);
			return this;
		}

		@Override
		public int at(int addr) {
			return addr < 0 || addr > 0xffff ? -1 : b[addr];
		}
	}

	/** Dodge $FB1B: save $BFF9, LDA #3, JSR sel, JSR $8003, restore, RTS. Preceded by a JMP. */
	private static Image dodge() {
		return new Image()
				.put(0xfb15, 0x20, 0x1e, 0x80, 0x4c, 0xa6, 0xfa) // JSR $801E; JMP $FAA6
				.put(0xfb1b, 0xad, 0xf9, 0xbf, 0x48, 0xa9, 0x03, 0x20, 0x08, 0xff, 0x20, 0x03,
					0x80, 0x68, 0x20, 0x08, 0xff, 0x60)
				.put(0xfb2c, 0xad, 0xf9, 0xbf, 0x48, 0xa9, 0x04, 0x20, 0x08, 0xff, 0x20, 0x00,
					0x80, 0x4c, 0x27, 0xfb)
				.put(0xfb3b, 0xad, 0xf9, 0xbf, 0x48, 0xa9, 0x04, 0x20, 0x08, 0xff, 0x20, 0x24,
					0x80, 0x4c, 0x27, 0xfb);
	}

	@Test
	public void recognisesAStubAndItsEntryAfterAJmp() {
		FarCallStubRun.Stub s =
			FarCallStubRun.recognise(dodge(), 0xfb1f, a -> a == SEL, 0x8000, 0xbfff, 7);
		assertNotNull(s);
		assertEquals(0xfb1b, s.entry());
		assertEquals(3, s.bank());
		assertEquals(0x8003, s.slot());
		assertEquals(0xfb24, s.call());
		assertEquals(0xfb27, s.callEnd());
	}

	@Test
	public void entryAfterRtsAndDirectlyAtTheLoad() {
		Image m = dodge();
		assertEquals(0xfb2c,
			FarCallStubRun.recognise(m, 0xfb30, a -> a == SEL, 0x8000, 0xbfff, 7).entry());
		// no prefix at all: RTS then LDA #bank immediately
		m.put(0xfc00, 0x60, 0xa9, 0x01, 0x20, 0x08, 0xff, 0x4c, 0x00, 0x90);
		assertEquals(0xfc01,
			FarCallStubRun.recognise(m, 0xfc01, a -> a == SEL, 0x8000, 0xbfff, 7).entry());
	}

	@Test
	public void gapBetweenSelectAndSlotMayHoldStraightLineCode() {
		Image m = new Image().put(0xfc00, 0x60, 0xa9, 0x02, 0x20, 0x08, 0xff, 0xa2, 0x10, 0x20,
			0x00, 0x80, 0x60);
		FarCallStubRun.Stub s =
			FarCallStubRun.recognise(m, 0xfc01, a -> a == SEL, 0x8000, 0xbfff, 7);
		assertNotNull(s);
		assertEquals(0x8000, s.slot());
	}

	// ---- negatives ----

	@Test
	public void nonSelectorRoutineIsNotAStub() {
		// the identical bytes, but $FF08 is not a confirmed bank-select
		assertNull(FarCallStubRun.recognise(dodge(), 0xfb1f, a -> false, 0x8000, 0xbfff, 7));
	}

	@Test
	public void bankImmediateBeyondTheBankCountIsRejected() {
		assertNull(FarCallStubRun.recognise(dodge(), 0xfb1f, a -> a == SEL, 0x8000, 0xbfff, 2));
	}

	@Test
	public void callOutsideTheWindowIsRejected() {
		Image m = dodge().put(0xfb24, 0x20, 0x03, 0xe0); // JSR $E003, not the switched window
		assertNull(FarCallStubRun.recognise(m, 0xfb1f, a -> a == SEL, 0x8000, 0xbfff, 7));
	}

	@Test
	public void branchBetweenSelectAndSlotIsRejected() {
		Image m = dodge().put(0xfb24, 0xd0, 0x03, 0xea); // BNE
		assertNull(FarCallStubRun.recognise(m, 0xfb1f, a -> a == SEL, 0x8000, 0xbfff, 7));
	}

	@Test
	public void noFlowEndingBeforeThePrefixMeansNoEntry() {
		Image m = new Image().put(0xfc00, 0xea, 0xea, 0xea, 0xa9, 0x01, 0x20, 0x08, 0xff, 0x20,
			0x00, 0x80, 0x60); // NOPs, not a terminator, before the LDA
		assertNull(FarCallStubRun.recognise(m, 0xfc03, a -> a == SEL, 0x8000, 0xbfff, 7));
	}

	// ---- regions ----

	private static List<FarCallStubRun.Stub> stubs(Image m, int... loads) {
		List<FarCallStubRun.Stub> out = new ArrayList<>();
		for (int l : loads) {
			FarCallStubRun.Stub s =
				FarCallStubRun.recognise(m, l, a -> a == SEL, 0x8000, 0xbfff, 7);
			assertNotNull(Integer.toHexString(l), s);
			out.add(s);
		}
		return out;
	}

	@Test
	public void threeStubsWithAKnownOneFormARegion() {
		List<FarCallStubRun.Stub> st = stubs(dodge(), 0xfb1f, 0xfb30, 0xfb3f);
		List<FarCallStubRun.Region> r = FarCallStubRun.regions(st, load -> load == 0xfb30);
		assertEquals(1, r.size());
		assertEquals(3, r.get(0).stubs().size());
	}

	@Test
	public void aRegionWithNoKnownStubIsDropped() {
		List<FarCallStubRun.Stub> st = stubs(dodge(), 0xfb1f, 0xfb30, 0xfb3f);
		assertEquals(0, FarCallStubRun.regions(st, load -> false).size());
	}

	@Test
	public void twoStubsAreTooFew() {
		List<FarCallStubRun.Stub> st = stubs(dodge(), 0xfb1f, 0xfb30);
		assertEquals(0, FarCallStubRun.regions(st, load -> true).size());
	}

	@Test
	public void distantStubsSplitIntoSeparateRegions() {
		Image m = dodge();
		// the same three stubs again, 0x200 further on: two regions, each of three
		m.put(0xfd1b, 0x60);
		for (int i = 0; i < 3; i++) {
			int at = 0xfd1c + 0x10 * i;
			m.put(at, 0xa9, 0x01, 0x20, 0x08, 0xff, 0x20, 0x00, 0x80, 0x60);
		}
		List<FarCallStubRun.Stub> st = stubs(m, 0xfb1f, 0xfb30, 0xfb3f);
		st.addAll(stubs(m, 0xfd1c, 0xfd2c, 0xfd3c));
		assertEquals(2, FarCallStubRun.regions(st, load -> true).size());
		// anchoring only the second leaves exactly one
		assertEquals(1, FarCallStubRun.regions(st, load -> load == 0xfd2c).size());
	}
}
