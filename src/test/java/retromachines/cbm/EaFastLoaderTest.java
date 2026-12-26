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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.Test;

import retromachines.cbm.EaFastLoader.Call;
import retromachines.cbm.EaFastLoader.Chain;
import retromachines.cbm.EaFastLoader.TrackSector;

/** Pure-JUnit coverage of {@link EaFastLoader} (bead grm-i5zg) over synthetic disks. */
public class EaFastLoaderTest {

	/** grm-dnqs: what each loader call is said to do, with and without the disk. */
	@Test
	public void describesEachLoaderCall() {
		byte[] stage = { (byte) 0xA0, 21, (byte) 0xA2, 0, (byte) 0xA9, (byte) 0xE0, 0x20, 0, 2,
			(byte) 0xA9, (byte) 0xF0, 0x20, 0, 2, // $C00B
			(byte) 0xA0, 5, (byte) 0xA2, 1, (byte) 0xA9, (byte) 0x80, 0x20, 0, 2, // $C014
			(byte) 0xA0, 99, (byte) 0xA2, 0, (byte) 0xA9, (byte) 0xE0, 0x20, 0, 2, // no track 99
			(byte) 0xEA, 0x20, 0, 2 }; // nothing known
		Disk disk = new Disk();
		disk.chain(21, 0, 0x4000, new byte[300]);
		Map<Integer, String> calls = EaFastLoader.describeCalls(stage, 0xC000, disk);
		assertEquals(Map.of(0xC006, "EA loader: load chain 21/0 to $4000-$412B, EA_CHAIN_T21S00",
			0xC00B, "EA loader: end the drive's code", 0xC014, "EA loader: read sector 5/1"), calls);
		assertEquals("EA loader: load chain 21/0, EA_CHAIN_T21S00",
			EaFastLoader.describeCalls(stage, 0xC000, null).get(0xC006));
		assertEquals("EA loader: load chain 21/0 (sector 21/0 is missing or has a disk error), " +
			"EA_CHAIN_T21S00",
			EaFastLoader.describeCalls(stage, 0xC000, new Disk()).get(0xC006));
	}

	/** Sector map disk; absent sectors read as null (unreadable). */
	static final class Disk implements EaFastLoader.SectorSource {
		final Map<TrackSector, byte[]> sectors = new HashMap<>();

		@Override
		public byte[] sector(int track, int sector) {
			return sectors.get(new TrackSector(track, sector));
		}

		byte[] put(int track, int sector, int linkTrack, int linkSector) {
			byte[] d = new byte[256];
			d[0] = (byte) linkTrack;
			d[1] = (byte) linkSector;
			sectors.put(new TrackSector(track, sector), d);
			return d;
		}

		/**
		 * Writes {@code payload} as a chain: load address, XOR $EA, 254 bytes a sector from byte 2
		 * (the first holds the address there), the last sector's link sector = its byte count.
		 */
		void chain(int track, int sector, int load, byte[] payload) {
			byte[] all = new byte[payload.length + 2];
			all[0] = (byte) load;
			all[1] = (byte) (load >> 8);
			System.arraycopy(payload, 0, all, 2, payload.length);
			for (int i = 0; i < all.length; i++) {
				all[i] = (byte) (all[i] ^ 0xEA);
			}
			int pos = 0;
			int s = sector;
			while (true) {
				int take = Math.min(254, all.length - pos);
				boolean last = pos + take >= all.length;
				byte[] d = last ? put(track, s, 0, take) : put(track, s, track, s + 1);
				System.arraycopy(all, pos, d, 2, take);
				if (last) {
					return;
				}
				pos += take;
				s++;
			}
		}
	}

	private static byte[] bytes(int n, int seed) {
		byte[] b = new byte[n];
		for (int i = 0; i < n; i++) {
			b[i] = (byte) (i * 7 + seed);
		}
		return b;
	}

	@Test
	public void followsChainWithDriveLastBlockRule() {
		Disk disk = new Disk();
		// Three sectors: 252 + 254 + 10 data bytes (link sector 11: bytes 2..12 = 11 bytes, 1 more
		// than DOS's rule).
		byte[] plain = bytes(252 + 254 + 11, 3);
		byte[] d0 = disk.put(5, 0, 5, 1);
		byte[] d1 = disk.put(5, 1, 5, 2);
		byte[] d2 = disk.put(5, 2, 0, 11);
		d0[2] = (byte) (0x34 ^ 0xEA);
		d0[3] = (byte) (0x12 ^ 0xEA);
		for (int i = 0; i < 252; i++) {
			d0[4 + i] = (byte) (plain[i] ^ 0xEA);
		}
		for (int i = 0; i < 254; i++) {
			d1[2 + i] = (byte) (plain[252 + i] ^ 0xEA);
		}
		for (int i = 0; i < 11; i++) {
			d2[2 + i] = (byte) (plain[506 + i] ^ 0xEA);
		}
		Chain c = EaFastLoader.follow(disk, new TrackSector(5, 0));
		assertEquals(0x1234, c.loadAddress());
		assertEquals(3, c.path().size());
		assertEquals(plain.length, c.data().length);
		assertArrayEquals(plain, c.decoded());
		byte[] prg = c.prg();
		assertEquals(plain.length + 2, prg.length);
		assertEquals(0x34, prg[0] & 0xff);
		assertEquals(0x12, prg[1] & 0xff);
		assertEquals("EA_CHAIN_T05S00", c.memberBaseName());
	}

	@Test
	public void lastBlockThatIsAlsoTheFirst() {
		Disk disk = new Disk();
		byte[] d = disk.put(21, 0, 0, 9);
		d[2] = (byte) 0xEA;
		d[3] = (byte) (0x40 ^ 0xEA);
		d[4] = (byte) (0x11 ^ 0xEA);
		d[5] = (byte) (0x22 ^ 0xEA);
		Chain c = EaFastLoader.follow(disk, new TrackSector(21, 0));
		assertEquals(0x4000, c.loadAddress());
		// first block: bytes 4..(2+9)=10 -> 7 bytes
		assertEquals(7, c.data().length);
		assertEquals(0x11, c.decoded()[0]);
		assertEquals(0x22, c.decoded()[1]);
	}

	@Test
	public void linkTrackPast35EndsTheChain() {
		Disk disk = new Disk();
		byte[] d = disk.put(1, 1, 36, 4);
		d[2] = (byte) 0xEA;
		d[3] = (byte) 0xEA;
		Chain c = EaFastLoader.follow(disk, new TrackSector(1, 1));
		assertEquals(2, c.data().length);
	}

	private static void assertFollowFails(Disk disk, TrackSector from, String reason) {
		try {
			EaFastLoader.follow(disk, from);
			fail("expected failure: " + reason);
		}
		catch (IllegalStateException e) {
			assertTrue(e.getMessage(), e.getMessage().contains(reason));
		}
	}

	@Test
	public void validationFailures() {
		Disk loop = new Disk();
		loop.put(3, 0, 3, 1);
		loop.put(3, 1, 3, 0);
		assertFollowFails(loop, new TrackSector(3, 0), "loops");

		Disk badLink = new Disk();
		badLink.put(3, 0, 3, 30); // sector 30 does not exist on track 3
		assertFollowFails(badLink, new TrackSector(3, 0), "out of range");

		Disk gap = new Disk();
		gap.put(3, 0, 3, 1); // 3/1 unreadable
		assertFollowFails(gap, new TrackSector(3, 0), "missing");

		assertFollowFails(new Disk(), new TrackSector(40, 0), "out of range");
	}

	/** 35/13-style stage sector: bytes 4.. are code XOR $AA. */
	private static byte[] stage(byte[] code) {
		byte[] d = new byte[256];
		for (int i = 4; i < 256; i++) {
			d[i] = (byte) 0xAA;
		}
		for (int i = 0; i < code.length; i++) {
			d[4 + 20 + i] = (byte) (code[i] ^ 0xAA);
		}
		return d;
	}

	private static byte[] code(int... v) {
		byte[] b = new byte[v.length];
		for (int i = 0; i < v.length; i++) {
			b[i] = (byte) v[i];
		}
		return b;
	}

	@Test
	public void derivesStartThroughNextStageHopAndFinalRts() {
		Disk disk = new Disk();
		// 35/13: LDA #35 STA $18 LDA #14 STA $19 JMP $0203  ->  35/14
		disk.sectors.put(new TrackSector(35, 13),
			stage(code(0xA9, 35, 0x85, 0x18, 0xA9, 14, 0x85, 0x19, 0x4C, 0x03, 0x02)));
		// 35/14: LDA #1 STA $18 LDA #0 STA $19 RTS  ->  1/1
		disk.sectors.put(new TrackSector(35, 14),
			stage(code(0xA9, 1, 0x85, 0x18, 0xA9, 0, 0x85, 0x19, 0x60)));
		assertEquals(new TrackSector(1, 1),
			EaFastLoader.deriveStart(disk, new TrackSector(35, 13)));
		// A crack with the RTS directly in 35/13.
		assertEquals(new TrackSector(1, 1),
			EaFastLoader.deriveStart(disk, new TrackSector(35, 14)));
	}

	@Test
	public void theDriveStagesItWentThroughAreKept() {
		Disk disk = new Disk();
		disk.sectors.put(new TrackSector(35, 13),
			stage(code(0xA9, 35, 0x85, 0x18, 0xA9, 14, 0x85, 0x19, 0x4C, 0x03, 0x02)));
		disk.sectors.put(new TrackSector(35, 14),
			stage(code(0xA9, 1, 0x85, 0x18, 0xA9, 0, 0x85, 0x19, 0x60)));
		disk.chain(1, 1, 0xC000, code(0x60));
		EaFastLoader.Outcome o = EaFastLoader.recover(EaFastLoader.PIRATEBUSTERS, disk);
		assertEquals(2, o.stages().size());
		assertEquals("EA_DRIVE_T35S13", o.stages().get(0).memberBaseName());
		assertEquals("EA_DRIVE_T35S14", o.stages().get(1).memberBaseName());
		byte[] prg = o.stages().get(1).prg();
		assertEquals(254, prg.length);
		assertEquals(0x00, prg[0]);
		assertEquals(0x07, prg[1]);
		assertEquals((byte) 0xA9, prg[2 + 20]);
		// Without a proven end, a sector there need not be code.
		disk.sectors.remove(new TrackSector(35, 14));
		assertTrue(EaFastLoader.recover(EaFastLoader.PIRATEBUSTERS, disk).stages().isEmpty());
	}

	@Test
	public void singleSectorCallsAreDescribedAndAreNoChains() {
		// Marble Madness $1FAF: the buffer, then one sector, both from variables.
		byte[] stage = code(
			0xA6, 0xB3, 0xA4, 0xB4, 0xA9, 0x00, 0x20, 0x00, 0x02,
			0xAC, 0x23, 0x09, 0xAE, 0x25, 0x09, 0xA9, 0x80, 0x20, 0x00, 0x02,
			0xA0, 0x04, 0xA2, 0x00, 0xA9, 0x00, 0x20, 0x00, 0x02,
			0xA0, 0x04, 0xA2, 0x00, 0xA9, 0x12, 0x20, 0x00, 0x02);
		Map<Integer, String> calls = EaFastLoader.describeCalls(stage, 0x1FAF, null);
		assertEquals("EA loader: set the sector buffer, Y = high byte, X = low byte",
			calls.get(0x1FB5));
		assertEquals("EA loader: read one sector, Y = track, X = sector", calls.get(0x1FC0));
		assertEquals(3, calls.size());
		for (Call c : EaFastLoader.scanCalls(stage, 0x1FAF)) {
			assertFalse(c.isChainRequest());
		}
	}

	@Test
	public void startNotFound() {
		Disk disk = new Disk();
		disk.sectors.put(new TrackSector(35, 13), stage(code(0xEA, 0xEA, 0x60)));
		assertNull(EaFastLoader.deriveStart(disk, new TrackSector(35, 13)));
		assertNull(EaFastLoader.deriveStart(new Disk(), new TrackSector(35, 13)));
		// a hop loop is cut off after a few stages
		disk.sectors.put(new TrackSector(35, 13),
			stage(code(0xA9, 35, 0x85, 0x18, 0xA9, 13, 0x85, 0x19, 0x4C, 0x03, 0x02)));
		assertNull(EaFastLoader.deriveStart(disk, new TrackSector(35, 13)));
	}

	@Test
	public void scansCallSitesInAnyRegisterOrder() {
		byte[] stage = code(
			0xEA,
			0xA9, 0xE2, 0xA0, 0x02, 0xA2, 0x00, 0x20, 0x00, 0x02, // A Y X
			0xA2, 0x05, 0xA0, 0x13, 0xA9, 0xE0, 0x20, 0x00, 0x02, // X Y A
			0xA9, 0xF0, 0x20, 0x00, 0x02, // only A
			0xA0, 0x07, 0xA2, 0x01, 0xA9, 0x80, 0x20, 0x00, 0x02); // cmd $80
		List<Call> calls = EaFastLoader.scanCalls(stage, 0xC000);
		assertEquals(4, calls.size());
		assertEquals(0xC000 + 7, calls.get(0).address());
		assertEquals(Integer.valueOf(0xE2), calls.get(0).a());
		assertEquals(Integer.valueOf(2), calls.get(0).y());
		assertEquals(Integer.valueOf(0), calls.get(0).x());
		assertTrue(calls.get(0).isChainRequest());
		assertEquals(Integer.valueOf(0x13), calls.get(1).y());
		assertEquals(Integer.valueOf(5), calls.get(1).x());
		assertTrue(calls.get(1).isChainRequest());
		assertNull(calls.get(2).y());
		assertFalse(calls.get(2).isChainRequest());
		assertFalse(calls.get(3).isChainRequest()); // $80 is not a chain request
	}

	@Test
	public void detectsFamiliesByBanner() {
		assertSame(EaFastLoader.PIRATESLAYER, EaFastLoader.detect(
			"xx PIRATESLAYER BOOT PROGRAMMED".getBytes(StandardCharsets.US_ASCII)));
		assertSame(EaFastLoader.PIRATEBUSTERS, EaFastLoader.detect(
			"\0PIRATEBUSTERS BOOT VERSION 2.0".getBytes(StandardCharsets.US_ASCII)));
		assertNull(EaFastLoader.detect("PIRATESLAYER".getBytes(StandardCharsets.US_ASCII)));
	}

	@Test
	public void recoversFirstChainAndRequestedChains() {
		Disk disk = new Disk();
		// first stage at $C000: asks for 4/0 and 4/0 again (dedupe), 6/0 (missing -> problem), and
		// releases the drive with $F0.
		byte[] stage = code(
			0xA9, 0xE0, 0xA0, 4, 0xA2, 0, 0x20, 0x00, 0x02,
			0xA9, 0xE0, 0xA0, 4, 0xA2, 0, 0x20, 0x00, 0x02,
			0xA9, 0xE0, 0xA0, 6, 0xA2, 0, 0x20, 0x00, 0x02,
			0xA9, 0xF0, 0x20, 0x00, 0x02);
		disk.chain(3, 0, 0xC000, stage);
		byte[] second = bytes(700, 9);
		disk.chain(4, 0, 0x0800, second);
		EaFastLoader.Outcome o = EaFastLoader.recover(EaFastLoader.PIRATESLAYER, disk);
		assertEquals(2, o.chains().size());
		assertEquals(0xC000, o.chains().get(0).loadAddress());
		assertArrayEquals(stage, o.chains().get(0).decoded());
		assertEquals("EA_CHAIN_T04S00", o.chains().get(1).memberBaseName());
		assertEquals(0x0800, o.chains().get(1).loadAddress());
		assertArrayEquals(second, o.chains().get(1).decoded());
		assertEquals(1, o.problems().size());
		assertTrue(o.problems().get(0), o.problems().get(0).contains("6/0"));
	}

	@Test
	public void brokenFirstChainYieldsProblemAndNoChains() {
		EaFastLoader.Outcome o = EaFastLoader.recover(EaFastLoader.PIRATESLAYER, new Disk());
		assertTrue(o.chains().isEmpty());
		assertEquals(1, o.problems().size());
		EaFastLoader.Outcome b = EaFastLoader.recover(EaFastLoader.PIRATEBUSTERS, new Disk());
		assertTrue(b.chains().isEmpty());
		assertEquals(1, b.problems().size());
	}

	@Test
	public void d64WithLoaderBannerGainsChainMembers() {
		D64ImageTest.Builder b = new D64ImageTest.Builder(D64Image.SIZE_35_ERRORS);
		b.file(0x82, "EA".getBytes(StandardCharsets.US_ASCII), bytes(40, 1));
		b.file(0x82, "LOADER".getBytes(StandardCharsets.US_ASCII),
			"..PIRATESLAYER BOOT..".getBytes(StandardCharsets.US_ASCII));
		// Chain 3/0 is free: the builder put its files on tracks 1-2? Put the chain on track 3.
		Disk scratch = new Disk();
		byte[] plain = bytes(300, 5);
		scratch.chain(3, 0, 0x0600, plain);
		for (Map.Entry<TrackSector, byte[]> e : scratch.sectors.entrySet()) {
			int off = D64ImageTest.Builder.off(e.getKey().track(), e.getKey().sector());
			System.arraycopy(e.getValue(), 0, b.img, off, 256);
		}
		D64Image img = D64Image.parse(b.img);
		assertNotNull(img);
		D64Image.Member chain = null;
		for (D64Image.Member m : img.members()) {
			if (m.fileName().equals("EA_CHAIN_T03S00.prg")) {
				chain = m;
			}
		}
		assertNotNull(img.members().toString(), chain);
		assertEquals(302, chain.data().length);
		assertEquals(0x00, chain.data()[0] & 0xff);
		assertEquals(0x06, chain.data()[1] & 0xff);
		assertEquals(plain[0], chain.data()[2]);
	}

	@Test
	public void d64WithoutBannerGainsNothing() {
		D64ImageTest.Builder b = new D64ImageTest.Builder(D64Image.SIZE_35_ERRORS);
		b.file(0x82, "EA".getBytes(StandardCharsets.US_ASCII), bytes(40, 1));
		b.file(0x82, "LOADER".getBytes(StandardCharsets.US_ASCII), bytes(40, 2));
		D64Image img = D64Image.parse(b.img);
		assertEquals(2, img.members().size());
		assertTrue(img.problems().isEmpty());
	}
}
