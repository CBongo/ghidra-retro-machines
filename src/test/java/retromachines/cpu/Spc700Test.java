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
package retromachines.cpu;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.Test;

import retromachines.support.AbstractBundledLanguageTest;
import retromachines.vectors.VectorCase;
import retromachines.vectors.VectorParser;

/** {@link Spc700} against the vendored sample of the hardware test vectors (grm-m36q.7). */
public class Spc700Test {

	private final Map<Integer, Integer> memory = new HashMap<>();
	private final Spc700 cpu = new Spc700(new Nmos6502.Bus() {
		@Override
		public int read(int addr) {
			return memory.getOrDefault(addr, 0);
		}

		@Override
		public void write(int addr, int value) {
			assertTrue("byte " + value, value >= 0 && value <= 0xff);
			memory.put(addr, value);
		}
	});

	private String run(VectorCase c) {
		memory.clear();
		c.initialRam().forEach(b -> memory.put(b.address(), b.value()));
		Map<String, Integer> r = c.initialRegs();
		cpu.setA(r.get("a"));
		cpu.setX(r.get("x"));
		cpu.setY(r.get("y"));
		cpu.setS(r.get("sp"));
		cpu.setPc(r.get("pc"));
		cpu.setP(r.get("psw"));
		if (!cpu.step()) {
			return "stopped";
		}
		Map<String, Integer> after = Map.of("a", cpu.a(), "x", cpu.x(), "y", cpu.y(), "sp",
			cpu.s(), "pc", cpu.pc(), "psw", cpu.p());
		StringBuilder wrong = new StringBuilder();
		c.finalRegs().forEach((name, v) -> {
			if (!v.equals(after.get(name))) {
				wrong.append(' ').append(name).append(' ').append(after.get(name)).append(" not ")
						.append(v);
			}
		});
		c.finalRam().forEach(b -> {
			if (memory.getOrDefault(b.address(), 0) != b.value()) {
				wrong.append(" at ").append(b.address()).append(' ')
						.append(memory.get(b.address())).append(" not ").append(b.value());
			}
		});
		return wrong.toString();
	}

	@Test
	public void everyOpcodeDoesWhatTheProcessorDoes() throws IOException {
		File dir = new File(System.getProperty(AbstractBundledLanguageTest.MODULE_DIR_PROPERTY),
			"src/test/resources/spc700-vectors");
		List<String> wrong = new ArrayList<>();
		for (int op = 0; op < 0x100; op++) {
			if (op == 0x0f || op == 0xef || op == 0xff) {
				continue;
			}
			File f = new File(dir, String.format("%02x.json", op));
			try (Reader in = Files.newBufferedReader(f.toPath(), StandardCharsets.UTF_8)) {
				for (VectorCase c : VectorParser.parse(in)) {
					String w = run(c);
					if (!w.isEmpty()) {
						wrong.add(c.name() + ":" + w);
						break;
					}
				}
			}
		}
		assertEquals(List.of(), wrong);
	}

	@Test
	public void theLengthIsTheNumberOfBytesFetched() {
		StringBuilder fetched = new StringBuilder();
		StringBuilder stated = new StringBuilder();
		for (int op = 0; op < 0x100; op++) {
			int[] last = { 0x1000 };
			int code = op;
			Spc700 c = new Spc700(new Nmos6502.Bus() {
				@Override
				public int read(int addr) {
					if (addr >= 0x1000 && addr < 0x1004) {
						last[0] = Math.max(last[0], addr);
					}
					return addr == 0x1000 ? code : 0;
				}

				@Override
				public void write(int addr, int value) {
					// not looked at
				}
			});
			c.setPc(0x1000);
			c.setX(0x20);
			c.step();
			fetched.append(last[0] - 0xfff);
			stated.append(Spc700.length(op));
		}
		assertEquals(fetched.toString(), stated.toString());
	}
}
