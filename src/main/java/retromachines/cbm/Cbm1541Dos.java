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

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * A 1541 as seen through its DOS commands, over a {@link D64Image} (bead grm-5c93.3): what a C64
 * boot run talks to while the drive runs nothing but its own ROM. Pure logic, no Ghidra types.
 * <p>
 * The caller is the serial bus: {@link #listen}, {@link #write}, {@link #unlisten} to send and
 * {@link #talk}, {@link #read}, {@link #untalk} to receive. Bytes arrive one at a time, so a
 * loader that stores its command strings backwards or encrypted needs no special case.
 * <p>
 * Modelled: opening files by name ({@code *}, {@code ?}, {@code $}), {@code #} buffer channels, the
 * status channel, and {@code I}, {@code B-R}, {@code B-P}, {@code M-R}, {@code M-W}, {@code U1},
 * {@code U9} and {@code UJ}. Commands that make the drive run code that came from the disk or the
 * C64 are recorded as a {@link Delivery} and not executed: {@code M-E}, {@code B-E},
 * {@code U3}-{@code U8}, {@code &} files, and an {@code M-W} that puts a job in the job queue.
 * A program may also step the head with {@code M-W} and read the port back; see {@link #headMoved}.
 * Anything else, writing to the disk included, sets {@link #unmodelled()}.
 * <p>
 * Behaviour follows the 1541 DOS 2.6 ROM (325302-01 / 901229-05); the ROM address of each rule that
 * is not obvious is given beside it.
 */
final class Cbm1541Dos {

	/** How code reached the drive CPU. */
	enum DeliveryKind {
		MEMORY_EXECUTE("M-E"), BLOCK_EXECUTE("B-E"), USER_VECTOR("U3-U8"), UTILITY_FILE("&"),
		JOB_QUEUE("M-W to the job queue");

		final String label;

		DeliveryKind(String label) {
			this.label = label;
		}
	}

	/**
	 * The drive was told to run code.
	 *
	 * @param kind the command that did it
	 * @param entry the drive address it starts at, or -1 for a job-queue write (the job decides)
	 * @param command the command as printable text
	 * @param code the first bytes at the entry then, empty when there is no entry in RAM
	 */
	@SuppressWarnings("ArrayRecordComponent") // written once, only read
	record Delivery(DeliveryKind kind, int entry, String command, byte[] code) {
	}

	static final int RAM_SIZE = 0x800;
	private static final int COMMAND_BUFFER = 0x200;
	private static final int COMMAND_MAX = 41;
	private static final int COMMAND_CHANNEL = 15;
	private static final int BUFFERS = 5;
	private static final int BAM_BUFFER = 4;
	private static final int JOBS = 6;
	private static final int CR = 0x0D;
	/** Port B of the drive's second VIA: stepper (bits 0-1), motor, LED, write protect, density, sync. */
	private static final int HEAD_PORT = 0x1C00;
	/** Its direction register as the DOS sets it at $F259. */
	private static final int HEAD_PORT_OUTPUTS = 0x6F;

	/** An open channel: a file or reply read once ({@code buffer < 0}), or a {@code #} buffer. */
	private static final class Channel {
		final byte[] data;
		final int buffer;
		int position;
		int last;

		Channel(byte[] data) {
			this.data = data;
			this.buffer = -1;
			this.last = data.length - 1;
		}

		Channel(int buffer) {
			this.data = null;
			this.buffer = buffer;
			this.last = 0xFF;
		}
	}

	private final D64Image image;
	private final byte[] ram = new byte[RAM_SIZE];
	private final boolean[] ramWritten = new boolean[RAM_SIZE];
	private final Channel[] channels = new Channel[COMMAND_CHANNEL + 1];
	private final boolean[] bufferUsed = new boolean[BUFFERS];
	private final List<Delivery> deliveries = new ArrayList<>();
	private final ByteArrayOutputStream incoming = new ByteArrayOutputStream();
	private D64Image.DirEntry lastProgram;
	private String unmodelled;
	/** The last value a program wrote to {@link #HEAD_PORT}, or -1. */
	private int headPort = -1;
	private int channel;
	private boolean opening;
	private boolean lastByte;

	Cbm1541Dos(D64Image image) {
		this.image = image;
		bufferUsed[BAM_BUFFER] = true;
		status(73, "CBM DOS V2.6 1541", 0, 0);
	}

	// ------------------------------------------------------------------
	// The bus
	// ------------------------------------------------------------------

	/**
	 * LISTEN with a secondary address: {@code $6x} data for channel x, {@code $Ex} close,
	 * {@code $Fx} open.
	 */
	void listen(int secondary) {
		channel = secondary & 0x0F;
		opening = (secondary & 0xF0) == 0xF0;
		incoming.reset();
		if ((secondary & 0xF0) == 0xE0) {
			close(channel);
		}
	}

	/** A data byte from the C64. */
	void write(int value) {
		Channel c = channels[channel];
		if (!opening && channel != COMMAND_CHANNEL && c != null && c.buffer >= 0) {
			poke(bufferAddress(c.buffer) + c.position, value);
			c.position = (c.position + 1) & 0xFF;
			return;
		}
		if (!opening && channel != COMMAND_CHANNEL) {
			unmodelled = "write to file channel " + channel;
			return;
		}
		incoming.write(value);
	}

	/** UNLISTEN: an open or a command collected since {@link #listen} takes effect. */
	void unlisten() {
		byte[] text = incoming.toByteArray();
		incoming.reset();
		boolean wasOpening = opening;
		opening = false;
		if (channel == COMMAND_CHANNEL) {
			if (text.length > 0) {
				command(text);
			}
		}
		else if (wasOpening) {
			open(channel, text);
		}
	}

	/** TALK with a secondary address. */
	void talk(int secondary) {
		channel = secondary & 0x0F;
	}

	/** The next byte of the talking channel, or -1 when the drive has nothing to send. */
	int read() {
		Channel c = channels[channel];
		lastByte = false;
		if (c == null) {
			return -1;
		}
		if (c.buffer >= 0) {
			int v = ram[bufferAddress(c.buffer) + c.position] & 0xFF;
			lastByte = c.position == c.last;
			c.position = (c.position + 1) & 0xFF;
			return v;
		}
		if (c.position >= c.data.length) {
			return -1;
		}
		int v = c.data[c.position] & 0xFF;
		lastByte = c.position == c.last;
		c.position++;
		if (lastByte && channel == COMMAND_CHANNEL) {
			status(0, " OK", 0, 0);
		}
		return v;
	}

	/** Whether the byte {@link #read} last returned came with EOI. */
	boolean isLastByte() {
		return lastByte;
	}

	/** UNTALK. Nothing changes: a channel keeps its position. */
	void untalk() {
		// the position is kept in the channel
	}

	// ------------------------------------------------------------------
	// What the run asks afterwards
	// ------------------------------------------------------------------

	/** Every time the drive was told to run code, in order. */
	List<Delivery> deliveries() {
		return deliveries;
	}

	/** The first thing asked of the drive that this model does not do, or null. */
	String unmodelled() {
		return unmodelled;
	}

	/**
	 * Whether the program moved the drive head itself. Programs do that to see that a disk is an
	 * original: EA's loader rereads track 34 at the half tracks beside it, where an original has
	 * the same data again (a "fat track"). A .d64 cannot hold that; here the head stays put, so the
	 * rereads succeed as they do on an original.
	 */
	boolean headMoved() {
		return headPort >= 0;
	}

	/** The drive's RAM (shared, not copied). */
	byte[] ram() {
		return ram;
	}

	/** Which RAM bytes a command or a sector read stored (shared, not copied). */
	boolean[] ramWritten() {
		return ramWritten;
	}

	// ------------------------------------------------------------------
	// Channels
	// ------------------------------------------------------------------

	private static int bufferAddress(int buffer) {
		return 0x300 + buffer * 0x100;
	}

	private void poke(int addr, int value) {
		ram[addr] = (byte) value;
		ramWritten[addr] = true;
	}

	private void status(int code, String message, int track, int sector) {
		String s = String.format(Locale.ROOT, "%02d,%s,%02d,%02d\r", code, message, track, sector);
		channels[COMMAND_CHANNEL] = new Channel(s.getBytes(StandardCharsets.US_ASCII));
	}

	private void ok() {
		status(0, " OK", 0, 0);
	}

	private void close(int ch) {
		if (ch == COMMAND_CHANNEL) {
			for (int i = 0; i < COMMAND_CHANNEL; i++) {
				close(i);
			}
			return;
		}
		Channel c = channels[ch];
		if (c != null && c.buffer >= 0) {
			bufferUsed[c.buffer] = false;
		}
		channels[ch] = null;
	}

	private void open(int ch, byte[] name) {
		close(ch);
		int first = name.length == 0 ? 0 : name[0] & 0xFF;
		if (first == '#') {
			openBuffer(ch, name);
			return;
		}
		if (first == '$' && ch == 0) {
			channels[ch] = new Channel(listing());
			ok();
			return;
		}
		if (first == '$') {
			unmodelled = "raw directory read on channel " + ch;
			return;
		}
		if (ch == 1) {
			unmodelled = "SAVE " + printable(name);
			return;
		}
		// $D7C5: on channel 0 a name starting with '*' reloads the last program, if there was one.
		D64Image.DirEntry e =
			ch == 0 && first == '*' && lastProgram != null ? lastProgram : find(name);
		if (unmodelled != null) {
			return;
		}
		if (e == null) {
			status(62, "FILE NOT FOUND", 0, 0);
			return;
		}
		byte[] data = image.fileAt(e.track(), e.sector());
		if (data == null) {
			status(23, "READ ERROR", e.track(), e.sector());
			return;
		}
		if (ch == 0) {
			lastProgram = e;
		}
		channels[ch] = new Channel(data);
		ok();
	}

	/** {@code #} or {@code #n}. The first byte read is the buffer number ($CC07). */
	private void openBuffer(int ch, byte[] name) {
		int buffer = -1;
		if (name.length > 1) {
			int wanted = number(name, 1);
			buffer = wanted < BUFFERS && !bufferUsed[wanted] ? wanted : -1;
		}
		else {
			for (int b = 0; b < BUFFERS; b++) { // $D2BA takes the highest free one
				buffer = bufferUsed[b] ? buffer : b;
			}
		}
		if (buffer < 0) {
			status(70, "NO CHANNEL", 0, 0);
			return;
		}
		bufferUsed[buffer] = true;
		channels[ch] = new Channel(buffer);
		poke(bufferAddress(buffer), buffer);
		ok();
	}

	/** The directory entry an open names: {@code [0:]pattern[,type[,mode]]}. */
	private D64Image.DirEntry find(byte[] name) {
		int start = 0;
		int end = name.length;
		for (int i = 0; i < name.length; i++) {
			int c = name[i] & 0xFF;
			if (c == ':' && start == 0) {
				start = i + 1;
			}
			else if (c == ',') {
				end = Math.min(end, i);
				if (i + 1 < name.length && (name[i + 1] == 'W' || name[i + 1] == 'A')) {
					unmodelled = "open for writing: " + printable(name);
					return null;
				}
			}
			else if (c == CR && i == name.length - 1) {
				end = Math.min(end, i);
			}
		}
		for (D64Image.DirEntry e : image.directory()) {
			if ((e.type() & 0x87) > 0x80 && (e.type() & 7) != 4 &&
				matches(name, start, end, e.rawName())) {
				return e;
			}
		}
		return null;
	}

	private static boolean matches(byte[] pattern, int start, int end, byte[] rawName) {
		int n = 0;
		for (int i = start; i < end; i++, n++) {
			if (pattern[i] == '*') {
				return true;
			}
			if (n >= rawName.length || (rawName[n] & 0xFF) == 0xA0 ||
				(pattern[i] != '?' && pattern[i] != rawName[n])) {
				return false;
			}
		}
		return n > 0 && (n == rawName.length || (rawName[n] & 0xFF) == 0xA0);
	}

	/** The directory as the BASIC program {@code LOAD"$",8} gets. */
	private byte[] listing() {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(0x01);
		out.write(0x04);
		String[] types = { "DEL", "SEQ", "PRG", "USR", "REL" };
		for (D64Image.DirEntry e : image.directory()) {
			out.write(1);
			out.write(1);
			out.write(e.blocks() & 0xFF);
			out.write(e.blocks() >> 8);
			out.write('"');
			for (byte b : e.rawName()) {
				if ((b & 0xFF) != 0xA0) {
					out.write(b);
				}
			}
			out.write('"');
			out.write(' ');
			out.writeBytes(types[Math.min(e.type() & 7, 4)].getBytes(StandardCharsets.US_ASCII));
			out.write(0);
		}
		out.write(0);
		out.write(0);
		return out.toByteArray();
	}

	// ------------------------------------------------------------------
	// Commands
	// ------------------------------------------------------------------

	private void command(byte[] text) {
		// The command stays in RAM at $0200, where M-W copies its data from ($CB50).
		for (int i = 0; i < Math.min(text.length, COMMAND_MAX); i++) {
			ram[COMMAND_BUFFER + i] = text[i];
		}
		if (text.length > COMMAND_MAX) {
			status(32, "SYNTAX ERROR", 0, 0);
			return;
		}
		switch (text[0] & 0xFF) {
			case 'I' -> ok();
			case 'M' -> memory(text);
			case 'B' -> block(text);
			case 'U' -> user(text);
			case '&' -> utility(text);
			case 'V', 'N', 'S', 'R', 'C' -> unmodelled = "disk-writing command " + printable(text);
			default -> status(31, "SYNTAX ERROR", 0, 0);
		}
	}

	private int commandByte(int at) {
		return ram[COMMAND_BUFFER + at] & 0xFF;
	}

	private void memory(byte[] text) {
		if (text.length < 3 || text[1] != '-') {
			status(31, "SYNTAX ERROR", 0, 0);
			return;
		}
		int addr = commandByte(3) | commandByte(4) << 8;
		switch (text[2] & 0xFF) {
			case 'E' -> deliver(DeliveryKind.MEMORY_EXECUTE, addr, text);
			case 'R' -> {
				int count = text.length < 6 ? 1 : Math.max(1, commandByte(5)); // $CB24
				if (addr == HEAD_PORT && count == 1 && headPort >= 0) {
					// Outputs read back as written; write protect off and no sync read high.
					channels[COMMAND_CHANNEL] =
						new Channel(new byte[] { (byte) ((headPort & HEAD_PORT_OUTPUTS) | 0x90) });
					return;
				}
				if (addr + count > RAM_SIZE) {
					unmodelled = String.format(Locale.ROOT,
						"M-R of drive $%04X (ROM or I/O, not modelled)", addr);
					return;
				}
				byte[] reply = new byte[count];
				System.arraycopy(ram, addr, reply, 0, count);
				channels[COMMAND_CHANNEL] = new Channel(reply);
			}
			case 'W' -> {
				int count = Math.max(1, commandByte(5)); // $CB50 tests the count after a store
				boolean job = false;
				for (int i = 0; i < count; i++) {
					int to = (addr + i) & 0xFFFF;
					int v = commandByte((6 + i) & 0xFF);
					if (to < RAM_SIZE) {
						poke(to, v);
						job |= to < JOBS && v >= 0x80;
					}
					else if (to == HEAD_PORT) {
						headPort = v;
					}
				}
				if (job) {
					deliver(DeliveryKind.JOB_QUEUE, -1, text);
				}
				ok();
			}
			default -> status(31, "SYNTAX ERROR", 0, 0);
		}
	}

	private void deliver(DeliveryKind kind, int entry, byte[] text) {
		byte[] code = entry < 0 || entry >= RAM_SIZE ? new byte[0]
				: Arrays.copyOfRange(ram, entry, Math.min(entry + C64BootRun.ENTRY_BYTES, RAM_SIZE));
		deliveries.add(new Delivery(kind, entry, printable(text), code));
	}

	private void block(byte[] text) {
		int dash = indexOf(text, '-', 0);
		int sub = dash < 0 || dash + 1 >= text.length ? 0 : text[dash + 1] & 0xFF;
		int[] n = parameters(text);
		switch (sub) {
			case 'R' -> {
				Channel c = readSector(n);
				if (c != null) { // $CD42: byte 0 is the position of the last valid byte
					c.last = ram[bufferAddress(c.buffer)] & 0xFF;
					c.position = 1;
				}
			}
			case 'E' -> {
				Channel c = readSector(n);
				if (c != null) {
					deliver(DeliveryKind.BLOCK_EXECUTE, bufferAddress(c.buffer), text);
				}
			}
			case 'P' -> {
				Channel c = bufferChannel(n[0]);
				if (c != null) {
					c.position = n[1];
					ok();
				}
			}
			case 'W', 'A', 'F' -> unmodelled = "disk-writing command " + printable(text);
			default -> status(31, "SYNTAX ERROR", 0, 0);
		}
	}

	private void user(byte[] text) {
		if (text.length < 2) {
			status(31, "SYNTAX ERROR", 0, 0);
			return;
		}
		int index = (text[1] - 1) & 0x0F; // $CB72
		if (text[1] == '0') {
			ok();
		}
		else if (index == 0) {
			Channel c = readSector(parameters(text));
			if (c != null) {
				c.last = 0xFF;
				c.position = 0;
			}
		}
		else if (index == 1) {
			unmodelled = "disk-writing command " + printable(text);
		}
		else if (index < 8) {
			deliver(DeliveryKind.USER_VECTOR, 0x500 + 3 * (index - 2), text); // table at $FFEA
		}
		else if (index == 8) {
			ok(); // UI, UI+, UI-: bus timing only
		}
		else if (index == 9) {
			for (int i = 0; i < COMMAND_CHANNEL; i++) {
				close(i);
			}
			lastProgram = null;
			status(73, "CBM DOS V2.6 1541", 0, 0);
		}
		else {
			unmodelled = "user command " + printable(text);
		}
	}

	/** {@code &name}: blocks of [address][count][data][checksum], run at the first address ($E7A3). */
	private void utility(byte[] text) {
		D64Image.DirEntry e = find(text);
		byte[] data = e == null ? null : image.fileAt(e.track(), e.sector());
		if (data == null) {
			status(39, "FILE NOT FOUND", 0, 0);
			return;
		}
		int entry = -1;
		int at = 0;
		while (at + 3 <= data.length) {
			int addr = (data[at] & 0xFF) | (data[at + 1] & 0xFF) << 8;
			int count = data[at + 2] & 0xFF;
			count = count == 0 ? 0x100 : count;
			entry = entry < 0 ? addr : entry;
			for (int i = 0; i < count && at + 3 + i < data.length; i++) {
				if (addr + i < RAM_SIZE) {
					poke(addr + i, data[at + 3 + i]);
				}
			}
			at += 3 + count + 1;
		}
		if (entry < 0) {
			status(51, "OVERFLOW IN RECORD", 0, 0);
			return;
		}
		deliver(DeliveryKind.UTILITY_FILE, entry, text);
	}

	/** The buffer channel a block command names, or null with the status set. */
	private Channel bufferChannel(int ch) {
		Channel c = ch < 2 || ch >= 14 ? null : channels[ch]; // $CDD2
		if (c == null || c.buffer < 0) {
			status(70, "NO CHANNEL", 0, 0);
			return null;
		}
		return c;
	}

	/** Reads {@code n} = channel, drive, track, sector into the channel's buffer. */
	private Channel readSector(int[] n) {
		Channel c = bufferChannel(n[0]);
		if (c == null) {
			return null;
		}
		int track = n[2];
		int sector = n[3];
		int error = image.dosError(track, sector);
		if (error == 66) {
			status(66, "ILLEGAL TRACK OR SECTOR", track, sector);
			return null;
		}
		if (error != 0) {
			status(error, "READ ERROR", track, sector);
			return null;
		}
		byte[] data = image.rawSector(track, sector);
		for (int i = 0; i < data.length; i++) {
			poke(bufferAddress(c.buffer) + i, data[i]);
		}
		ram[6 + 2 * c.buffer] = (byte) track;
		ram[7 + 2 * c.buffer] = (byte) sector;
		ok();
		return c;
	}

	// ------------------------------------------------------------------
	// Text
	// ------------------------------------------------------------------

	/** Up to four numbers after the ':' (or from offset 3), as $CC6F reads them. */
	private static int[] parameters(byte[] text) {
		int[] n = new int[4];
		int colon = indexOf(text, ':', 0);
		int at = colon < 0 ? 3 : colon + 1;
		int k = 0;
		while (at < text.length && k < n.length) {
			int c = text[at] & 0xFF;
			if (c == ' ' || c == 0x1D || c == ',') {
				at++;
				continue;
			}
			n[k++] = number(text, at);
			while (at < text.length && text[at] >= '0' && text[at] <= '?') {
				at++;
			}
			at++;
		}
		return n;
	}

	/** The decimal number at {@code at}: only the last three digits count, modulo 256 ($CCA1). */
	private static int number(byte[] text, int at) {
		int v = 0;
		for (int i = at; i < text.length && text[i] >= '0' && text[i] <= '?'; i++) {
			v = (v * 10 + (text[i] & 0x0F)) % 1000;
		}
		return v & 0xFF;
	}

	private static int indexOf(byte[] text, int c, int from) {
		for (int i = from; i < text.length; i++) {
			if (text[i] == c) {
				return i;
			}
		}
		return -1;
	}

	private static String printable(byte[] text) {
		StringBuilder sb = new StringBuilder();
		for (byte b : text) {
			int c = b & 0xFF;
			if (c >= 0x20 && c < 0x7F) {
				sb.append((char) c);
			}
			else {
				sb.append(String.format(Locale.ROOT, "<%02X>", c));
			}
		}
		return sb.toString();
	}
}
