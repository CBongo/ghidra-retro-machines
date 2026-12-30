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
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.stream.Collectors;

import ghidra.program.model.address.Address;

import retromachines.descriptor.DescriptorHints.StatedOpcode;

/**
 * What one handler of a bytecode interpreter does to the stream (bead grm-m36q.1).
 *
 * @param opcode the opcode, or the table slot when the interpreter masks the byte
 * @param handler the handler's first instruction
 * @param operands the stream bytes the handler reads, by offset from the opcode
 * @param effects what it does to the stream pointer
 * @param ends how its paths end
 * @param complete whether every path was followed to an end
 * @param code the instructions its paths come to
 * @param stated what the game descriptor says about it, or null
 * @param skipped how many bytes the driver's own look-ahead skips for it, or 0
 */
record BytecodeOpcode(int opcode, Address handler, SortedMap<Integer, Operand> operands,
		Set<Effect> effects, Set<End> ends, boolean complete, Set<Address> code,
		StatedOpcode stated, int skipped) {

	/** What a handler does to the stream pointer. */
	enum Effect {
		/** Jumps to an address it read from the stream: a call of native code. */
		NATIVE("native call"),
		/** Calls native code at an address from somewhere else, and goes on when it returns. */
		NATIVE_COMPUTED("native call of a computed address"),
		/** Loads the stream pointer from the stream. */
		GOTO("goto"),
		/** Jumps through the stream pointer: native code goes on after an inline stream. */
		RESUME("resume native code"),
		/** Copies the stream pointer elsewhere, as a call or the start of a repeat does. */
		SAVE("save pointer"),
		/** Loads the stream pointer from somewhere other than the stream. */
		LOAD("load pointer"),
		/** Moves the stream pointer on. */
		ADVANCE("advance");

		final String label;

		Effect(String label) {
			this.label = label;
		}
	}

	/** What an operand byte is used as; of two uses the later one here counts. */
	enum Operand {
		BYTE("byte"),
		/** Indexes a table. */
		INDEX("table index"),
		/** Half of an address the handler reads or writes through. */
		ADDRESS("address"),
		/** Half of an address in the stream, or an offset added to the stream pointer. */
		STREAM("stream address"),
		/** Half of the address of native code. */
		NATIVE("native address");

		final String label;

		Operand(String label) {
			this.label = label;
		}
	}

	/** The way a path ends. */
	enum EndKind {
		/** At the next opcode, {@code value} bytes on. */
		NEXT,
		/** The interpreter returns with the pointer {@code value} bytes on. */
		YIELD,
		/** At an address made from the operand at {@code value}. */
		GOTO,
		/** At a pointer that was loaded from somewhere else. */
		LOAD,
		/** In native code after the stream. */
		RESUME,
		/** Not known. */
		LOST
	}

	/** One way a path ends. */
	record End(EndKind kind, int value) {}

	/** How far a length can be trusted. */
	enum LengthKind {
		/** The game descriptor says so. */
		STATED,
		/** Every path was followed, and all that go on do so at this distance. */
		PROVEN,
		/** The handler does not say, but the code that looks ahead skips so many bytes. */
		SKIPPED,
		/** No path goes on after the opcode, so the length is the bytes the handler reads. */
		READ,
		/** Paths go on at different distances. */
		VARIABLE,
		/** Every path stays at the opcode: the end of a stream. */
		STAYS,
		/** Every path that was followed goes on at this distance, but some were not followed. */
		LIKELY,
		/** No path that was followed says. */
		UNKNOWN
	}

	/** {@return the distances from this opcode at which the stream goes on} */
	SortedSet<Integer> distances() {
		SortedSet<Integer> out = new TreeSet<>();
		for (End e : ends) {
			if ((e.kind == EndKind.NEXT || e.kind == EndKind.YIELD) && e.value != 0) {
				out.add(e.value);
			}
		}
		return out;
	}

	private boolean endsBy(EndKind kind) {
		return ends.stream().anyMatch(e -> e.kind == kind);
	}

	/** {@return how far {@link #length} can be trusted} */
	LengthKind lengthKind() {
		if (stated != null && stated.length() > 0) {
			return LengthKind.STATED;
		}
		LengthKind own = derivedKind();
		return skipped > 0 && (own == LengthKind.UNKNOWN || own == LengthKind.LIKELY)
				? LengthKind.SKIPPED : own;
	}

	/** {@return whether the length is certain, wherever that is known from} */
	boolean isSure() {
		return switch (lengthKind()) {
			case STATED, PROVEN, SKIPPED -> true;
			default -> false;
		};
	}

	/** {@return this, with the length the look-ahead gives it} */
	BytecodeOpcode skippedBy(int length) {
		return new BytecodeOpcode(opcode, handler, operands, effects, ends, complete, code, stated,
			length);
	}

	/** {@return whether the look-ahead skips another length than the one that was proven} */
	boolean skippedWrong() {
		return skipped > 0 && derivedKind() == LengthKind.PROVEN &&
			distances().first() != skipped;
	}

	/** {@return whether the descriptor states another length than the one that was proven} */
	boolean contradicted() {
		return lengthKind() == LengthKind.STATED && derivedKind() == LengthKind.PROVEN &&
			distances().first() != stated.length();
	}

	private LengthKind derivedKind() {
		SortedSet<Integer> on = distances();
		if (!complete || ends.isEmpty() || endsBy(EndKind.LOST)) {
			return on.size() == 1 && on.first() > 0 ? LengthKind.LIKELY : LengthKind.UNKNOWN;
		}
		if (on.size() > 1) {
			return LengthKind.VARIABLE;
		}
		if (on.size() == 1) {
			return on.first() > 0 ? LengthKind.PROVEN : LengthKind.UNKNOWN;
		}
		if (endsBy(EndKind.GOTO) || endsBy(EndKind.LOAD) || endsBy(EndKind.RESUME)) {
			return LengthKind.READ;
		}
		return LengthKind.STAYS;
	}

	/** {@return the length in bytes, the opcode included, or -1 when it is not known} */
	int length() {
		return switch (lengthKind()) {
			case STATED -> stated.length();
			case PROVEN, LIKELY -> distances().first();
			case SKIPPED -> skipped;
			case READ, STAYS -> operands.isEmpty() ? 1 : operands.lastKey() + 1;
			case VARIABLE, UNKNOWN -> -1;
		};
	}

	/** {@return one line: length, operands, and what happens to the stream pointer} */
	String describe() {
		StringBuilder sb = new StringBuilder(switch (lengthKind()) {
			case STATED, PROVEN, SKIPPED -> bytes(length());
			case LIKELY -> "probably " + bytes(length());
			case READ -> "reads " + bytes(length());
			case STAYS -> "stays";
			case VARIABLE -> "variable length " + distances();
			case UNKNOWN -> "unknown length";
		});
		// past an unknown length the bytes read may belong to the next opcode
		SortedMap<Integer, Operand> shown = operands.headMap(Math.max(length(), 1));
		if (!shown.isEmpty()) {
			sb.append("; operands ").append(shown.entrySet().stream()
					.map(e -> "+" + e.getKey() + " " + operand(e.getKey(), e.getValue()))
					.collect(Collectors.joining(", ")));
		}
		String does = effects.stream()
				.filter(e -> e != Effect.ADVANCE)
				.sorted()
				.map(e -> e.label)
				.collect(Collectors.joining(", "));
		return does.isEmpty() ? sb.toString() : sb.append("; ").append(does).toString();
	}

	private String operand(int offset, Operand use) {
		String name = stated == null ? null : stated.operands().get(offset);
		return name == null ? use.label : name + " (" + use.label + ")";
	}

	/** {@return the opcode in hex, and its name when the descriptor gives one} */
	String title() {
		String number = String.format("%02x", opcode);
		return stated == null || stated.name() == null ? number : number + " " + stated.name();
	}

	private static String bytes(int n) {
		return n == 1 ? "1 byte" : n + " bytes";
	}
}
