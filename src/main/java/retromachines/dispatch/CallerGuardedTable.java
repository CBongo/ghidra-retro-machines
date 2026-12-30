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

import static ghidra.program.model.pcode.AttributeId.*;
import static ghidra.program.model.pcode.ElementId.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.AddressXML;
import ghidra.program.model.pcode.DecoderException;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.pcode.PackedDecode;
import ghidra.program.model.pcode.PackedEncode;
import ghidra.program.model.scalar.Scalar;
import ghidra.util.UndefinedFunction;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dataflow.IndexGuardRecovery;

/**
 * The jump table of {@code JMP [table+X]} when only the routine's callers check the index
 * (grm-1kqf).
 *
 * <p>The decompiler sees one routine at a time, so it reads all 128 slots that an 8-bit index
 * reaches. In a memory image with no holes, such as an SPC700 snapshot, every slot leads
 * somewhere, and it follows them all. For Super Mario World's 7-byte command dispatcher
 * ({@code $0D40}: 25 real entries, at slots 90 and up) it grew to 3 GB in 30 seconds and died, once
 * for each analyzer that asked. {@link IndexGuardRecovery} reads the answer from the callers, so
 * {@link JumpTableBoundAnalyzer} takes the table from here, in the form that the decompiler would
 * have given it, and does not decompile.
 */
final class CallerGuardedTable {

	/** Slots of a word table that an 8-bit index can reach. */
	private static final int SLOTS = 128;

	private CallerGuardedTable() {
	}

	/**
	 * The tables of {@code function}, or null unless it has a computed jump and callers' guards
	 * bound every one that it has.
	 */
	static JumpTable[] tablesOf(Program program, Function function, TaskMonitor monitor)
			throws CancelledException {
		List<JumpTable> tables = new ArrayList<>();
		// a stand-in for a routine that is no function yet has only its first byte for a body
		AddressSetView body = function instanceof UndefinedFunction
				? CreateFunctionCmd.getFunctionBody(program, function.getEntryPoint(), monitor)
				: function.getBody();
		InstructionIterator it = program.getListing().getInstructions(body, true);
		while (it.hasNext()) {
			monitor.checkCancelled();
			Instruction instr = it.next();
			if (!instr.getFlowType().isJump() || !instr.getFlowType().isComputed()) {
				continue;
			}
			JumpTable table = tableAt(program, instr);
			if (table == null) {
				return null;
			}
			tables.add(table);
		}
		return tables.isEmpty() ? null : tables.toArray(JumpTable[]::new);
	}

	private static JumpTable tableAt(Program program, Instruction jump) {
		Address base = tableOf(jump);
		IndexGuardRecovery.Span span =
			base == null ? null : IndexGuardRecovery.recover(program, jump, base, 2);
		if (span == null || !span.viaCaller()) {
			return null;
		}
		try {
			byte[] words = new byte[2 * SLOTS];
			if (program.getMemory().getBytes(base, words) != words.length) {
				return null;
			}
			List<Address> cases = new ArrayList<>();
			for (int i = 0; i < words.length; i += 2) {
				cases.add(base.getNewAddress((words[i] & 0xff) | (words[i + 1] & 0xff) << 8));
			}
			return build(program, jump.getMinAddress(), base, cases);
		}
		catch (MemoryAccessException | AddressOutOfBoundsException | IOException |
				DecoderException e) {
			return null;
		}
	}

	/** The table in the operand of {@code JMP [table+X]}, or null for another form of jump. */
	private static Address tableOf(Instruction jump) {
		Scalar base = null;
		int registers = 0;
		for (int i = 0; i < jump.getNumOperands(); i++) {
			for (Object o : jump.getOpObjects(i)) {
				if (o instanceof Register) {
					registers++;
				}
				else if (o instanceof Scalar s) {
					if (base != null) {
						return null;
					}
					base = s;
				}
			}
		}
		if (base == null || registers != 1) {
			return null;
		}
		AddressSpace space = jump.getMinAddress().getAddressSpace();
		return space.getAddress(base.getUnsignedValue());
	}

	/** Only {@link JumpTable#decode} can give a table its load table, so it goes through that. */
	private static JumpTable build(Program program, Address jump, Address base,
			List<Address> cases) throws IOException, DecoderException {
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		PackedEncode encoder = new PackedEncode(bytes);
		encoder.openElement(ELEM_JUMPTABLE);
		AddressXML.encode(encoder, jump);
		for (int i = 0; i < cases.size(); i++) {
			encoder.openElement(ELEM_DEST);
			AddressXML.encodeAttributes(encoder, cases.get(i));
			encoder.writeUnsignedInteger(ATTRIB_LABEL, i);
			encoder.closeElement(ELEM_DEST);
		}
		encoder.openElement(ELEM_LOADTABLE);
		encoder.writeSignedInteger(ATTRIB_SIZE, 2);
		encoder.writeSignedInteger(ATTRIB_NUM, cases.size());
		AddressXML.encode(encoder, base);
		encoder.closeElement(ELEM_LOADTABLE);
		encoder.closeElement(ELEM_JUMPTABLE);
		bytes.write(0); // the end of a message
		PackedDecode decoder = new PackedDecode(program.getAddressFactory());
		decoder.open(bytes.size(), "caller-guarded table");
		decoder.ingestStreamToNextTerminator(new ByteArrayInputStream(bytes.toByteArray()));
		decoder.endIngest();
		JumpTable table = new JumpTable();
		table.decode(decoder);
		return table;
	}
}
