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
// 65816 16-bit access presentation census (bead grm-9nxj.61, 65816 ctx_NW no-wrap word access; measurement). Run as
// REALROM_EXTRA_POSTSCRIPT=NoWrapMeasure.java REALROM_WORK_DIR=<dir> on a snes-analysis row, once
// per configuration (GRM_NOWRAP=off | b | a, see W65816NoWrapAnalyzer), then diff the NWM lines.
// Read-only. Emits:
//   NWM insns=N wide16=N nw1=N         instructions, 16-bit memory accesses, those decoded with ctx_NW=1
//   NWM pcode LOAD1=N LOAD2=N STORE1=N STORE2=N   byte vs word LOAD/STORE p-code ops, whole program
//   NWM refs total=N offset=N defbyte=N defword=N defother=N undef=N
//                                       non-flow data refs from instructions; OffsetReference count
//                                       (IndexedDataRangeAnalyzer output); what datum sits at targets
//   NWM io wide=N word=N split=N [reason=N ...]
//                                       (grm-9nxj.88) 16-bit accesses whose operand-0 data reference may
//                                       touch I/O per retromachines.descriptor.IoMap: how many took the
//                                       word form (typed 2-byte register) and why the rest stayed split
//   NWM stats funcs=N
//   NWM decomp <addr> <name> lines=N concat=N    for GRM_NW_FUNCS (default 4) functions picked
//   NWMULTI <addr> <insn> nw=<bit> <refs>   with GRM_NW_MULTI=1: every instruction with >1 memory
//                                       reference on operand 0 (what IndexedDataRangeAnalyzer declines as multi)
//   NWMC <line>                        the C of each, so two configurations can be diffed
// The functions are picked from the listing alone (small bodies with >= 3 16-bit accesses, every
// k-th by address), so every configuration picks the same ones.
//@category RetroMachines.Test

package probe;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import retromachines.descriptor.IoMap;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.OffsetReference;
import ghidra.program.model.symbol.Reference;

public class NoWrapMeasure extends GhidraScript {

	private static final Set<String> M_OPS = Set.of("ADC", "AND", "BIT", "CMP", "EOR", "LDA",
		"ORA", "SBC", "STA", "ASL", "DEC", "INC", "LSR", "ROL", "ROR", "TRB", "TSB", "STZ");
	private static final Set<String> X_OPS = Set.of("CPX", "CPY", "LDX", "LDY", "STX", "STY");

	@Override
	protected void run() throws Exception {
		Register mf = currentProgram.getRegister("ctx_MF");
		Register xf = currentProgram.getRegister("ctx_XF");
		Register nw = currentProgram.getRegister("ctx_NW");
		if (mf == null || xf == null) {
			println("NWM not a 65816 program");
			return;
		}
		long insns = 0, wide = 0, nw1 = 0, l1 = 0, l2 = 0, s1 = 0, s2 = 0;
		long refs = 0, offs = 0, dbyte = 0, dword = 0, dother = 0, undef = 0;
		List<Function> cands = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			int w = 0, n = 0;
			for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
				n++;
				if (isWide(ins, mf, xf)) {
					w++;
				}
			}
			if (w >= 3 && n <= 60) {
				cands.add(f);
			}
		}
		IoMap io = IoMap.of(currentProgram);
		long ioWide = 0, ioWord = 0, ioSplit = 0;
		java.util.TreeMap<String, Integer> ioWhy = new java.util.TreeMap<>();
		for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
			insns++;
			if (isWide(ins, mf, xf)) {
				wide++;
			}
			if (nw != null) {
				BigInteger v = ins.getValue(nw, false);
				if (v != null && v.signum() != 0) {
					nw1++;
				}
			}
			if (isWide(ins, mf, xf)) {
				for (Reference r : ins.getReferencesFrom()) {
					if (!r.isMemoryReference() || r.getReferenceType().isFlow() ||
						r.getOperandIndex() != 0) {
						continue;
					}
					long a = r.getToAddress().getOffset();
					if (!io.mayTouchIo(a, a + 1)) {
						continue;
					}
					ioWide++;
					BigInteger v = nw == null ? null : ins.getValue(nw, false);
					if (v != null && v.signum() != 0) {
						ioWord++;
					}
					else {
						ioSplit++;
						String repr = ins.getDefaultOperandRepresentation(0);
						Data d = currentProgram.getListing().getDataContaining(r.getToAddress());
						String why = repr.contains(",X") || repr.contains(",Y") ? "indexed" :
							d == null || !d.isDefined() ? "untyped" :
							d.getNumComponents() > 0 || d.getLength() != 1 ? "typed-other" : "typed-byte";
						ioWhy.merge(why, 1, Integer::sum);
					}
					break;
				}
			}
			for (PcodeOp op : ins.getPcode()) {
				if (op.getOpcode() == PcodeOp.LOAD && op.getOutput() != null) {
					if (op.getOutput().getSize() == 1) {
						l1++;
					}
					else if (op.getOutput().getSize() == 2) {
						l2++;
					}
				}
				else if (op.getOpcode() == PcodeOp.STORE) {
					int sz = op.getInput(2).getSize();
					if (sz == 1) {
						s1++;
					}
					else if (sz == 2) {
						s2++;
					}
				}
			}
			if (System.getenv("GRM_NW_MULTI") != null) {
				List<Reference> op0 = new ArrayList<>();
				for (Reference r : ins.getReferencesFrom()) {
					if (r.isMemoryReference() && r.getOperandIndex() == 0) {
						op0.add(r);
					}
				}
				if (op0.size() > 1) {
					StringBuilder sb = new StringBuilder();
					for (Reference r : op0) {
						sb.append(' ').append(r.getToAddress()).append('/').append(r.getReferenceType())
								.append('/').append(r.getSource()).append(r.isPrimary() ? "/P" : "");
					}
					println("NWMULTI " + ins.getMinAddress() + " " + ins + " mf=" + ins.getValue(mf, false) + " nw=" +
						(nw == null ? "-" : ins.getValue(nw, false)) + sb);
				}
			}
			for (Reference r : ins.getReferencesFrom()) {
				if (!r.isMemoryReference() || r.getReferenceType().isFlow()) {
					continue;
				}
				refs++;
				if (r instanceof OffsetReference) {
					offs++;
				}
				Data d = currentProgram.getListing().getDataAt(r.getToAddress());
				if (d == null || !d.isDefined()) {
					undef++;
				}
				else if (d.getLength() == 1) {
					dbyte++;
				}
				else if (d.getLength() == 2) {
					dword++;
				}
				else {
					dother++;
				}
			}
		}
		println("NWM insns=" + insns + " wide16=" + wide + " nw1=" + nw1);
		println("NWM pcode LOAD1=" + l1 + " LOAD2=" + l2 + " STORE1=" + s1 + " STORE2=" + s2);
		println("NWM refs total=" + refs + " offset=" + offs + " defbyte=" + dbyte + " defword=" +
			dword + " defother=" + dother + " undef=" + undef);
		println("NWM io wide=" + ioWide + " word=" + ioWord + " split=" + ioSplit + " " + ioWhy);
		println("NWM stats funcs=" + currentProgram.getFunctionManager().getFunctionCount() +
			" candidates=" + cands.size());

		String nf = System.getenv("GRM_NW_FUNCS");
		int want = nf == null || nf.isBlank() ? 4 : Integer.parseInt(nf.trim());
		if (want <= 0 || cands.isEmpty()) {
			return;
		}
		DecompInterface ifc = new DecompInterface();
		ifc.openProgram(currentProgram);
		try {
			int step = Math.max(1, cands.size() / want);
			for (int i = 0, got = 0; i < cands.size() && got < want; i += step, got++) {
				Function f = cands.get(i);
				DecompileResults res = ifc.decompileFunction(f, 60, monitor);
				if (!res.decompileCompleted()) {
					println("NWM decomp " + f.getEntryPoint() + " FAILED");
					continue;
				}
				String c = res.getDecompiledFunction().getC();
				String[] lines = c.split("\n");
				int concat = 0;
				for (String l : lines) {
					if (l.contains("CONCAT") || l.contains("(byte)") || l.contains("SUB21") ||
						l.contains("SUB")) {
						concat++;
					}
				}
				println("NWM decomp " + f.getEntryPoint() + " " + f.getName() + " lines=" +
					lines.length + " concat=" + concat);
				for (String l : lines) {
					println("NWMC " + f.getEntryPoint() + " " + l);
				}
			}
		}
		finally {
			ifc.dispose();
		}
	}

	private static boolean isWide(Instruction ins, Register mf, Register xf) {
		String m = ins.getMnemonicString();
		boolean mOp = M_OPS.contains(m);
		if (!mOp && !X_OPS.contains(m)) {
			return false;
		}
		if (ins.getNumOperands() < 1) {
			return false;
		}
		String r = ins.getDefaultOperandRepresentation(0);
		if (r.startsWith("#") || r.equals("A") || r.isEmpty()) {
			return false;
		}
		BigInteger v = ins.getValue(mOp ? mf : xf, false);
		return v != null && v.signum() == 0;
	}
}
