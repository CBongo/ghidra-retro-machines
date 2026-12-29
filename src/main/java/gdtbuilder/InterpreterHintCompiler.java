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
package gdtbuilder;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Validates a game descriptor's {@code interpreters:} (bead grm-m36q.1, docs/SCHEMA.md): names and
 * lengths a person gives to the opcodes of an embedded bytecode interpreter.
 */
final class InterpreterHintCompiler {

	private InterpreterHintCompiler() {
	}

	/**
	 * Checks and copies the hint.
	 *
	 * @param descriptor the game descriptor
	 * @return the entries, or null when it has none
	 */
	static List<Map<String, Object>> build(Map<String, Object> descriptor) {
		if (!descriptor.containsKey("interpreters")) {
			return null;
		}
		List<Map<String, Object>> out = new ArrayList<>();
		Set<String> seen = new LinkedHashSet<>();
		for (Map<?, ?> in : maps(descriptor.get("interpreters"), "descriptor 'interpreters:'")) {
			Map<String, Object> e = new LinkedHashMap<>();
			String ctx = "interpreters item";
			keys(in, ctx, "table", "block", "name", "opcodes", "provenance");
			long table = number(in, "table", ctx, 0, 0xFFFFFF);
			ctx += " (table " + table + ")";
			e.put("table", table);
			if (in.containsKey("block")) {
				e.put("block", GameCompiler.checkBlockName(String.valueOf(in.get("block")), ctx));
			}
			text(in, "name", ctx, e, false);
			if (!seen.add(e.get("block") + "@" + table)) {
				throw new IllegalArgumentException(ctx + " is listed twice");
			}
			if (in.containsKey("opcodes")) {
				e.put("opcodes", opcodes(in.get("opcodes"), ctx));
			}
			text(in, "provenance", ctx, e, true);
			out.add(e);
		}
		return out;
	}

	private static List<Map<String, Object>> opcodes(Object obj, String outer) {
		List<Map<String, Object>> out = new ArrayList<>();
		Set<Long> seen = new LinkedHashSet<>();
		for (Map<?, ?> in : maps(obj, outer + ": 'opcodes:'")) {
			keys(in, outer + ": opcode", "opcode", "name", "length", "operands");
			Map<String, Object> e = new LinkedHashMap<>();
			long opcode = number(in, "opcode", outer, 0, 0xFF);
			String ctx = outer + ": opcode " + opcode;
			if (!seen.add(opcode)) {
				throw new IllegalArgumentException(ctx + " is listed twice");
			}
			e.put("opcode", opcode);
			text(in, "name", ctx, e, false);
			long length = 0x100;
			if (in.containsKey("length")) {
				length = number(in, "length", ctx, 1, 0xFF);
				e.put("length", length);
			}
			if (in.containsKey("operands")) {
				List<Map<String, Object>> operands = new ArrayList<>();
				Set<Long> offsets = new LinkedHashSet<>();
				for (Map<?, ?> o : maps(in.get("operands"), ctx + ": 'operands:'")) {
					keys(o, ctx + ": operand", "offset", "name");
					Map<String, Object> operand = new LinkedHashMap<>();
					long offset = number(o, "offset", ctx, 1, length - 1);
					if (!offsets.add(offset)) {
						throw new IllegalArgumentException(
							ctx + ": operand offset " + offset + " is listed twice");
					}
					operand.put("offset", offset);
					text(o, "name", ctx, operand, true);
					operands.add(operand);
				}
				e.put("operands", operands);
			}
			if (e.size() == 1) {
				throw new IllegalArgumentException(ctx + " states nothing");
			}
			out.add(e);
		}
		return out;
	}

	private static List<Map<?, ?>> maps(Object obj, String what) {
		if (!(obj instanceof List<?> list) || list.isEmpty()) {
			throw new IllegalArgumentException(what + " must be a non-empty list");
		}
		List<Map<?, ?>> out = new ArrayList<>();
		for (Object o : list) {
			if (!(o instanceof Map<?, ?> m)) {
				throw new IllegalArgumentException(what + ": each item must be a mapping");
			}
			out.add(m);
		}
		return out;
	}

	private static void keys(Map<?, ?> in, String ctx, String... allowed) {
		for (Object key : in.keySet()) {
			if (!List.of(allowed).contains(String.valueOf(key))) {
				throw new IllegalArgumentException(
					ctx + " has unknown key '" + key + "' " + List.of(allowed));
			}
		}
	}

	private static long number(Map<?, ?> in, String key, String ctx, long min, long max) {
		Object v = in.get(key);
		if (!(v instanceof Integer || v instanceof Long)) {
			throw new IllegalArgumentException(
				ctx + ": '" + key + ":' must be an integer, got: " + v);
		}
		long n = ((Number) v).longValue();
		if (n < min || n > max) {
			throw new IllegalArgumentException(
				ctx + ": '" + key + ":' " + n + " is outside " + min + ".." + max);
		}
		return n;
	}

	private static void text(Map<?, ?> in, String key, String ctx, Map<String, Object> out,
			boolean required) {
		if (!required && !in.containsKey(key)) {
			return;
		}
		if (!(in.get(key) instanceof String s) || s.isBlank()) {
			throw new IllegalArgumentException(ctx + " needs a non-empty string '" + key + ":'");
		}
		out.put(key, s);
	}
}
