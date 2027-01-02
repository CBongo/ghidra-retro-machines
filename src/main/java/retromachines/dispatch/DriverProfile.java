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
package retromachines.dispatch;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.framework.Application;
import ghidra.program.database.mem.AddressSourceInfo;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.BytecodeOpcode.End;
import retromachines.dispatch.BytecodeOpcode.EndKind;
import retromachines.dispatch.BytecodeStreams.Command;
import retromachines.dispatch.BytecodeStreams.Song;
import retromachines.dispatch.BytecodeStreams.Start;
import retromachines.dispatch.Formula.Op;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.InterpreterState.Field;
import retromachines.dispatch.InterpreterState.Known;
import retromachines.dispatch.OpcodeMeaning.Fade;
import retromachines.dispatch.OpcodeMeaning.Statement;

/**
 * What the analysis knows of a music driver, as JSON for programs that extract the music (bead
 * grm-m36q.33). {@link InterpreterDocument} says the same to people.
 *
 * <p><b>Facts only.</b> It says what the code does: which byte goes where, in how many ticks. That
 * the byte is the volume is for the reader to find out. What is not worked out is listed under
 * {@code gaps}. The same program always gives the same text.
 *
 * <p>The format has a version, {@link #VERSION}. Numbers are decimal; addresses are strings, as the
 * listing has them.
 */
public final class DriverProfile {

	/** The name and version of the format. */
	public static final String VERSION = "music-driver/v1";

	private final Program program;
	private final TaskMonitor monitor;

	private DriverProfile(Program program, TaskMonitor monitor) {
		this.program = program;
		this.monitor = monitor;
	}

	/**
	 * Writes the profile.
	 *
	 * @param program an analyzed program; it is not changed
	 * @param monitor checked while it works
	 * @return the JSON text, or null when the program has no interpreter
	 * @throws CancelledException if the monitor is cancelled
	 */
	public static String of(Program program, TaskMonitor monitor) throws CancelledException {
		List<Known> all = new ArrayList<>();
		for (Interpreter i : InterpreterDetector.find(program, monitor)) {
			if (i.isInterpreter()) {
				all.add(new Known(i, OpcodeMeanings.of(program, i, monitor)));
			}
		}
		if (all.isEmpty()) {
			return null;
		}
		DriverProfile p = new DriverProfile(program, monitor);
		JsonObject root = new JsonObject();
		root.addProperty("schema_version", VERSION);
		root.add("generator", p.generator());
		root.add("source", p.source());
		List<InterpreterState> states = InterpreterState.of(program, all, monitor);
		JsonArray drivers = new JsonArray();
		for (int n = 0; n < all.size(); n++) {
			drivers.add(p.new Driver(all.get(n), states.get(n)).write());
		}
		root.add("interpreters", drivers);
		Gson gson = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
		return gson.toJson(root) + "\n";
	}

	private JsonObject generator() {
		JsonObject out = new JsonObject();
		out.addProperty("name", "ghidra-retro-machines");
		out.addProperty("ghidra", Application.getApplicationVersion());
		return out;
	}

	private JsonObject source() {
		JsonObject out = new JsonObject();
		out.addProperty("program", program.getName());
		out.addProperty("sha256", program.getExecutableSHA256());
		out.addProperty("format", program.getExecutableFormat());
		out.addProperty("language", program.getLanguageID().getIdAsString());
		return out;
	}

	private static String text(Address a) {
		return a == null ? null : a.toString();
	}

	private static JsonArray texts(Collection<Address> all) {
		JsonArray out = new JsonArray();
		new TreeSet<>(all).forEach(a -> out.add(text(a)));
		return out;
	}

	private static JsonArray strings(Collection<String> all) {
		JsonArray out = new JsonArray();
		all.forEach(out::add);
		return out;
	}

	/** An address, with its place in the file when it was loaded from there. */
	private void place(JsonObject to, Address a) {
		to.addProperty("at", text(a));
		AddressSourceInfo info = program.getMemory().getAddressSourceInfo(a);
		if (info != null && info.getFileOffset() >= 0) {
			to.addProperty("file_offset", info.getFileOffset());
		}
	}

	private static String lower(Enum<?> e) {
		return e.name().toLowerCase(Locale.ROOT);
	}

	// ---------------------------------------------------------------- formulas

	/**
	 * A formula as a tree. {@code number} has a value; {@code operand} the offset of a byte or word
	 * of the command; {@code cell} an address; {@code index} is what chooses the voice; the others
	 * have arguments.
	 */
	private static JsonObject formula(Formula f) {
		JsonObject out = new JsonObject();
		switch (f.op()) {
			case NUMBER -> {
				out.addProperty("op", "number");
				out.addProperty("value", f.n());
			}
			case BYTE, SIGNED, WORD -> {
				out.addProperty("op", "operand");
				out.addProperty("offset", f.n());
				out.addProperty("size", f.op() == Op.WORD ? 2 : 1);
				if (f.op() == Op.SIGNED) {
					out.addProperty("signed", true);
				}
			}
			case CELL8, CELL16 -> {
				out.addProperty("op", "cell");
				out.addProperty("address", f.n());
				out.addProperty("size", f.op() == Op.CELL16 ? 2 : 1);
			}
			case LOAD8, LOAD16 -> {
				out.addProperty("op", "load");
				out.addProperty("size", f.op() == Op.LOAD16 ? 2 : 1);
				out.add("address", formula(f.x()));
			}
			case DSP -> {
				out.addProperty("op", "dsp");
				if (f.x() == null) {
					out.addProperty("register", f.n());
				}
				else {
					out.add("register_at", formula(f.x()));
				}
			}
			default -> {
				out.addProperty("op", lower(f.op()));
				JsonArray args = new JsonArray();
				for (Formula part : new Formula[] { f.x(), f.y(), f.z() }) {
					if (part != null) {
						args.add(formula(part));
					}
				}
				if (!args.isEmpty()) {
					out.add("args", args);
				}
			}
		}
		return out;
	}

	private static void add(JsonObject to, String name, Formula f) {
		if (f != null) {
			to.add(name, formula(f));
		}
	}

	// ---------------------------------------------------------------- one interpreter

	private final class Driver {
		private final Interpreter i;
		private final OpcodeMeanings.Result meanings;
		private final InterpreterState state;
		private final CellNames names;
		private final BytecodeStreams streams;
		private final BytecodeStreamWriter writer;
		private final List<String> gaps = new ArrayList<>();

		Driver(Known known, InterpreterState state) throws CancelledException {
			i = known.interpreter();
			meanings = known.meanings();
			this.state = state;
			names = new CellNames(program, meanings);
			streams = new BytecodeStreams(program, i, monitor);
			writer = new BytecodeStreamWriter(program, i, streams, meanings, names, "");
		}

		/** {@return what is known of this interpreter} */
		JsonObject write() throws CancelledException {
			do {
				streams.follow();
			}
			while (streams.findMore());
			JsonObject out = new JsonObject();
			if (i.name() != null) {
				out.addProperty("stated_name", i.name());
			}
			String purpose =
				InterpreterPurpose.of(program, i, meanings.stack() != null, false, monitor);
			if (purpose == null) {
				gaps.add("what the interpreter is for");
			}
			else {
				out.addProperty("purpose", purpose);
			}
			out.add("dispatch", dispatch());
			out.add("timing", timing());
			out.add("opcodes", opcodes());
			out.add("changes_per_tick", changes());
			if (meanings.notes() != null) {
				out.add("notes", notes(meanings.notes()));
			}
			else {
				gaps.add("which bytes are notes");
			}
			out.add("state", state());
			out.add("streams", streams());
			out.add("gaps", strings(gaps));
			return out;
		}

		private JsonObject dispatch() {
			JsonObject out = new JsonObject();
			out.addProperty("fetch", text(i.stream().fetch()));
			out.addProperty("jump", text(i.jump()));
			out.addProperty("table", text(i.table()));
			out.addProperty("high_table", text(i.highTable()));
			out.addProperty("position", i.stream().describe());
			out.addProperty("slots", i.slots());
			if (i.ahead() != null) {
				out.addProperty("look_ahead_fetch", text(i.ahead().stream().fetch()));
			}
			if (i.stated() != null && i.stated().other() != null) {
				out.addProperty("stated_other_bytes", i.stated().other());
			}
			return out;
		}

		// ------------------------------------------------------------ timing

		private JsonObject timing() throws CancelledException {
			JsonObject out = new JsonObject();
			if (StreamWalker.isSpc700(program)) {
				out.add("timers", DriverTimers.of(program, i, monitor).json());
			}
			else {
				gaps.add("which interrupt or timer runs the driver");
			}
			gaps.add("how the timer and the tempo make a tick");
			if (!meanings.changes().isEmpty()) {
				gaps.add("which clock each change per tick goes by");
			}
			return out;
		}

		// ------------------------------------------------------------ opcodes

		private JsonArray opcodes() {
			JsonArray out = new JsonArray();
			for (BytecodeOpcode o : i.opcodes()) {
				out.add(opcode(o));
			}
			return out;
		}

		private JsonObject opcode(BytecodeOpcode o) {
			JsonObject out = new JsonObject();
			out.addProperty("opcode", o.opcode());
			out.addProperty("hex", String.format("%02x", o.opcode()));
			if (o.stated() != null && o.stated().name() != null) {
				out.addProperty("stated_name", o.stated().name());
			}
			JsonObject handler = new JsonObject();
			place(handler, o.handler());
			out.add("handler", handler);
			JsonObject length = new JsonObject();
			if (o.length() >= 0) {
				length.addProperty("bytes", o.length());
			}
			length.addProperty("certainty", lower(o.lengthKind()));
			out.add("length", length);
			JsonArray operands = new JsonArray();
			o.operands().forEach((at, use) -> {
				JsonObject one = new JsonObject();
				one.addProperty("offset", at);
				one.addProperty("use", use.label);
				String name = o.stated() == null ? null : o.stated().operands().get(at);
				if (name != null) {
					one.addProperty("stated_name", name);
				}
				operands.add(one);
			});
			out.add("operands", operands);
			out.add("stream_effects",
				strings(o.effects().stream().map(DriverProfile::lower).sorted().toList()));
			out.add("ends", ends(o));
			OpcodeMeaning m = writer.meaningOf(o);
			if (m == null) {
				out.add("gaps", strings(List.of("what it does")));
				return out;
			}
			meaning(out, m, names.of(o));
			if (m.ahead() != null) {
				JsonObject ahead = new JsonObject();
				meaning(ahead, m.ahead(), names.of(o));
				out.add("look_ahead", ahead);
			}
			return out;
		}

		/** Where its paths leave the stream; at a yield, the interpreter waits for a later tick. */
		private JsonArray ends(BytecodeOpcode o) {
			JsonArray out = new JsonArray();
			o.ends().stream().sorted(Comparator.comparing(End::kind).thenComparingInt(End::value))
					.forEach(e -> {
						JsonObject one = new JsonObject();
						one.addProperty("kind", lower(e.kind()));
						if (e.kind() == EndKind.NEXT || e.kind() == EndKind.YIELD) {
							one.addProperty("bytes_on", e.value());
						}
						else if (e.kind() == EndKind.GOTO) {
							one.addProperty("operand", e.value());
						}
						out.add(one);
					});
			return out;
		}

		private void meaning(JsonObject out, OpcodeMeaning m, CellNames called) {
			if (m.verb() != null) {
				out.addProperty("verb", m.verb());
			}
			out.addProperty("text", m.text(called));
			JsonArray statements = new JsonArray();
			m.statements().forEach(s -> statements.add(statement(s, called)));
			out.add("statements", statements);
			if (!m.fades().isEmpty()) {
				JsonArray fades = new JsonArray();
				m.fades().forEach(f -> fades.add(fade(f, m, called)));
				out.add("fades", fades);
			}
			out.addProperty("whole", m.isWhole());
			if (!m.isWhole()) {
				out.add("gaps", strings(List.of(m.gapText())));
			}
		}

		private JsonObject statement(Statement s, CellNames called) {
			JsonObject out = new JsonObject();
			out.addProperty("kind", lower(s.kind()));
			add(out, "when", s.when());
			add(out, "place", s.place());
			add(out, "value", s.value());
			add(out, "size", s.size());
			if (s.note() != null) {
				out.addProperty("note", s.note());
			}
			out.addProperty("text", s.text(called, false));
			return out;
		}

		private JsonObject fade(Fade f, OpcodeMeaning m, CellNames called) {
			JsonObject out = new JsonObject();
			add(out, "when", f.when());
			add(out, "value", f.place());
			add(out, "target", f.to());
			add(out, "step", f.step());
			upper(out, f.upper());
			add(out, "ticks", f.ticks());
			add(out, "delay", f.delay());
			out.addProperty("step_set_elsewhere", f.later());
			JsonArray parts = new JsonArray();
			for (int n = 0; n < m.statements().size(); n++) {
				if (f.parts().contains(m.statements().get(n))) {
					parts.add(n);
				}
			}
			out.add("statements", parts);
			out.addProperty("text", f.text(called));
			return out;
		}

		private void upper(JsonObject to, List<Fade.Upper> upper) {
			if (upper.isEmpty()) {
				return;
			}
			JsonArray out = new JsonArray();
			for (Fade.Upper u : upper) {
				JsonObject one = new JsonObject();
				add(one, "value", u.place());
				add(one, "step", u.step());
				out.add(one);
			}
			to.add("upper_bytes", out);
		}

		private JsonArray changes() {
			JsonArray out = new JsonArray();
			for (Fades.Change c : meanings.changes()) {
				JsonObject one = new JsonObject();
				one.addProperty("size", c.wide() ? 2 : 1);
				add(one, "counter_at", c.counter());
				add(one, "delay_at", c.delay());
				add(one, "value_at", c.value());
				add(one, "step_at", c.step());
				if (!c.upper().isEmpty()) {
					JsonArray upper = new JsonArray();
					for (Fade.Upper u : c.upper()) {
						JsonObject byteAt = new JsonObject();
						add(byteAt, "value_at", u.place());
						add(byteAt, "step_at", u.step());
						upper.add(byteAt);
					}
					one.add("upper_bytes", upper);
				}
				add(one, "set_at_last_tick_from", c.goal());
				one.addProperty("text", c.toString());
				out.add(one);
			}
			return out;
		}

		// ------------------------------------------------------------ notes

		private JsonObject notes(NoteBytes n) {
			JsonObject out = new JsonObject();
			out.addProperty("divisor", n.divisor());
			out.addProperty("pitch_is_quotient", n.pitchHigh());
			if (n.pitchTable() >= 0) {
				out.addProperty("frequency_table", n.pitchTable());
			}
			if (n.durationTable() >= 0) {
				out.addProperty("duration_table", n.durationTable());
			}
			out.addProperty("text", n.describe());
			JsonArray bytes = new JsonArray();
			n.notes().forEach((b, note) -> {
				JsonObject one = new JsonObject();
				one.addProperty("byte", b);
				one.addProperty("kind", note.kind().label);
				if (note.pitch() >= 0) {
					one.addProperty("pitch", note.pitch());
				}
				if (note.length() >= 0) {
					one.addProperty("length", note.length());
				}
				if (note.duration() >= 0) {
					one.addProperty("duration", note.duration());
				}
				bytes.add(one);
			});
			out.add("bytes", bytes);
			return out;
		}

		// ------------------------------------------------------------ state

		private JsonObject state() {
			JsonObject out = new JsonObject();
			if (state.hasVoices()) {
				out.addProperty("layout", state.isBlock() ? "blocks" : "arrays");
				known(out, "pointer", state.pointer(), -1);
				known(out, "base", state.base(), -1);
				known(out, "stride", state.stride(), 0);
				known(out, "voices", state.count(), 0);
				out.add("voice_fields", fields(state.fields()));
			}
			else {
				gaps.add("where the voices are kept");
			}
			out.add("cells", fields(state.cells()));
			return out;
		}

		private void known(JsonObject to, String name, int value, int unknown) {
			if (value != unknown) {
				to.addProperty(name, value);
			}
		}

		private JsonArray fields(SortedMap<Integer, Field> all) {
			JsonArray out = new JsonArray();
			all.forEach((at, f) -> {
				JsonObject one = new JsonObject();
				one.addProperty("at", at);
				one.addProperty("size", f.size());
				if (f.name() != null) {
					one.addProperty("name", f.name());
				}
				one.add("written_by", users(f.writes()));
				one.add("read_by", users(f.reads()));
				out.add(one);
			});
			return out;
		}

		/** The opcodes and the routines that some instructions are in, and the instructions. */
		private JsonObject users(Set<Address> at) {
			TreeSet<Integer> opcodes = new TreeSet<>();
			TreeSet<Address> routines = new TreeSet<>();
			for (Address a : at) {
				boolean handler = false;
				for (BytecodeOpcode o : i.opcodes()) {
					if (o.code().contains(a)) {
						opcodes.add(o.opcode());
						handler = true;
					}
				}
				Function f = program.getFunctionManager().getFunctionContaining(a);
				if (!handler && f != null) {
					routines.add(f.getEntryPoint());
				}
			}
			JsonObject out = new JsonObject();
			JsonArray numbers = new JsonArray();
			opcodes.forEach(numbers::add);
			out.add("opcodes", numbers);
			out.add("routines", texts(routines));
			out.add("instructions", texts(at));
			return out;
		}

		// ------------------------------------------------------------ streams

		private JsonObject streams() throws CancelledException {
			JsonObject out = new JsonObject();
			JsonArray starts = new JsonArray();
			for (Start s : new TreeMap<>(streams.starts).values()) {
				JsonObject one = new JsonObject();
				place(one, s.at());
				if (s.name() != null) {
					one.addProperty("name", s.name());
				}
				if (s.from() != null) {
					one.addProperty("address_from", text(s.from()));
				}
				starts.add(one);
			}
			out.add("starts", starts);
			JsonArray songs = new JsonArray();
			for (Song s : streams.songs) {
				JsonObject one = new JsonObject();
				one.addProperty("table", s.table());
				one.addProperty("name", s.name());
				place(one, s.at());
				JsonObject parts = new JsonObject();
				new TreeMap<>(s.parts()).forEach((part, at) -> parts.addProperty(part, text(at)));
				one.add("parts", parts);
				songs.add(one);
			}
			out.add("songs", songs);
			JsonArray commands = new JsonArray();
			for (Command c : streams.commands.values()) {
				monitor.checkCancelled();
				commands.add(command(c));
			}
			out.add("commands", commands);
			JsonArray stops = new JsonArray();
			streams.stops.forEach((at, why) -> {
				JsonObject one = new JsonObject();
				place(one, at);
				one.addProperty("why", why);
				stops.add(one);
			});
			out.add("stops", stops);
			if (starts.isEmpty()) {
				gaps.add("where the streams start");
			}
			return out;
		}

		private JsonObject command(Command c) {
			JsonObject out = new JsonObject();
			place(out, c.at());
			byte[] bytes = new byte[c.length()];
			int n = 0;
			try {
				n = program.getMemory().getBytes(c.at(), bytes);
			}
			catch (MemoryAccessException e) {
				n = 0; // the length says how many there should have been
			}
			JsonArray values = new JsonArray();
			int[] command = new int[n];
			for (int k = 0; k < n; k++) {
				command[k] = bytes[k] & 0xff;
				values.add(command[k]);
			}
			out.add("bytes", values);
			if (c.opcode() == null) {
				out.addProperty("in_table", false);
			}
			else {
				out.addProperty("opcode", c.opcode().opcode());
				OpcodeMeaning m = writer.meaningOf(c.opcode());
				String does = m == null || n < c.length() ? ""
						: m.text(names.of(c.opcode()), command);
				if (!does.isEmpty()) {
					out.addProperty("text", does);
				}
			}
			if (!c.jumps().isEmpty()) {
				out.add("goes_on_at", texts(c.jumps()));
			}
			if (c.last()) {
				out.addProperty("last", true);
			}
			return out;
		}
	}
}
