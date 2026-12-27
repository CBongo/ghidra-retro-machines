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
package retromachines.w65816;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dataflow.CpuRegs;
import retromachines.dataflow.PcodeShapes;

/**
 * Reads what a program passes to its system calls and where it puts their results (bead
 * grm-1.10.53). It follows the stack and A, X and Y through straight-line code, byte by byte: a byte
 * is a constant, a copy of a byte in memory, or part of a call's result. Anything that it cannot
 * follow, and any place that a jump can reach, makes them unknown.
 * <p>
 * Constant propagation cannot be asked instead: it keeps one reference for each call, whatever the
 * number of pointers passed.
 */
final class W65816CallValues {

	/**
	 * What one call says about the data at {@code at}. A {@code pointed} claim comes from a constant
	 * address passed for a pointer, and {@code type} is what it points to, or null when the
	 * declaration does not say. Any other claim is a variable passed by value or given a result.
	 * {@code name} is the argument's, or null.
	 */
	record Claim(Address at, DataType type, String name, boolean pointed) {
	}

	private enum Kind {
		CONSTANT, MEMORY, RESULT
	}

	/** One byte: its value, its address, or its offset in the result of {@code call}. */
	private record Value(Kind kind, long n, Function call) {
	}

	/** The first argument byte above the return address, in the called function's stack. */
	private static final int FIRST_ARGUMENT = W65816DeclaredCall.RETURN_ADDRESS + 1;
	private static final int LDA_ABSOLUTE = 0xAD;
	private static final int LDA_LONG = 0xAF;
	private static final int LDX_ABSOLUTE = 0xAE;
	private static final int LDY_ABSOLUTE = 0xAC;
	private static final int STA_ABSOLUTE = 0x8D;
	private static final int STA_LONG = 0x8F;
	private static final int STX_ABSOLUTE = 0x8E;
	private static final int STY_ABSOLUTE = 0x8C;

	private final Program program;
	private final AddressSpace space;
	private final Register[][] registers;
	private final Register ctxM;
	private final Register ctxX;
	private final List<Claim> claims = new ArrayList<>();

	/** The stack, its top last; null is an unknown byte. */
	private final List<Value> stack = new ArrayList<>();
	/** The two bytes of A, X and Y, or null. */
	private final Map<W65816Shapes.Role, Value[]> held = new HashMap<>();
	/** Where each two bytes of the last call's result went, by their offset in it. */
	private final Map<Integer, Address> stored = new HashMap<>();

	private W65816CallValues(Program program) {
		this.program = program;
		this.space = program.getAddressFactory().getDefaultAddressSpace();
		CpuRegs regs = CpuRegs.of(program.getLanguage());
		this.registers = new Register[][] { { regs.acc(), regs.accWide() }, { regs.x(), regs.xLow() },
			{ regs.y(), regs.yLow() } };
		this.ctxM = program.getRegister("ctx_MF");
		this.ctxX = program.getRegister("ctx_XF");
	}

	/** What the declared calls of {@code program} say about its data. */
	static List<Claim> read(Program program, TaskMonitor monitor) throws CancelledException {
		W65816CallValues v = new W65816CallValues(program);
		Instruction previous = null;
		for (Instruction i : program.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			if (previous == null || !i.getAddress().equals(previous.getFallThrough()) ||
				isTarget(program, i.getAddress())) {
				v.forget();
			}
			v.step(i);
			previous = i;
		}
		return v.claims;
	}

	/** The declared system function {@code i} calls, or null. */
	static Function callee(Program program, Instruction i) {
		if (!i.getFlowType().isCall()) {
			return null;
		}
		Address[] flows = i.getFlows();
		return flows.length == 1 && W65816DeclaredCall.argumentBytes(program, flows[0]) >= 0
				? program.getFunctionManager().getFunctionAt(flows[0])
				: null;
	}

	private static boolean isTarget(Program program, Address at) {
		for (Reference r : program.getReferenceManager().getReferencesTo(at)) {
			if (r.getReferenceType().isFlow()) {
				return true;
			}
		}
		return false;
	}

	private void forget() {
		stack.clear();
		held.clear();
		stored.clear();
	}

	private void step(Instruction i) {
		Function callee = callee(program, i);
		if (callee != null) {
			call(callee);
			return;
		}
		if (i.getFlowType().isCall() || W65816Shapes.rebasesStack(i)) {
			forget();
			return;
		}
		boolean wide = isZero(i, ctxM) && isZero(i, ctxX);
		W65816Shapes.Push push = W65816Shapes.push(i);
		if (push != null) {
			push(push, wide);
			return;
		}
		W65816Shapes.Pull pull = W65816Shapes.pull(i);
		if (pull != null) {
			Value[] bytes = new Value[Math.max(2, pull.bytes())];
			for (int b = 0; b < pull.bytes(); b++) {
				bytes[b] = pop();
			}
			held.put(pull.role(), wide && pull.bytes() == 2 ? bytes : null);
			return;
		}
		if (!wide) {
			held.clear();
			return;
		}
		move(i);
	}

	private void push(W65816Shapes.Push push, boolean wide) {
		Value[] from = wide && push.bytes() == 2 ? held.get(push.role()) : null;
		for (int b = push.bytes() - 1; b >= 0; b--) {
			stack.add(push.constant() != null
					? new Value(Kind.CONSTANT, push.constant() >> (8 * b) & 0xFF, null)
					: from == null ? null : from[b]);
		}
	}

	private Value pop() {
		return stack.isEmpty() ? null : stack.remove(stack.size() - 1);
	}

	/** An instruction that leaves the stack alone and runs with 16-bit registers. */
	private void move(Instruction i) {
		W65816Shapes.ConstLoad constant = W65816Shapes.constLoad(i);
		if (constant != null) {
			held.put(constant.role(), new Value[] {
				new Value(Kind.CONSTANT, constant.value() & 0xFF, null),
				new Value(Kind.CONSTANT, constant.value() >> 8 & 0xFF, null) });
			return;
		}
		W65816Shapes.Transfer transfer = W65816Shapes.transfer(i);
		if (transfer != null) {
			held.put(transfer.dst(), held.get(transfer.src()));
			return;
		}
		int opcode = opcode(i);
		switch (opcode) {
			case STA_ABSOLUTE, STA_LONG -> store(i, W65816Shapes.Role.A);
			case STX_ABSOLUTE -> store(i, W65816Shapes.Role.X);
			case STY_ABSOLUTE -> store(i, W65816Shapes.Role.Y);
			case LDA_ABSOLUTE, LDA_LONG -> load(i, W65816Shapes.Role.A);
			case LDX_ABSOLUTE -> load(i, W65816Shapes.Role.X);
			case LDY_ABSOLUTE -> load(i, W65816Shapes.Role.Y);
			default -> {
				W65816Shapes.Role[] roles =
					{ W65816Shapes.Role.A, W65816Shapes.Role.X, W65816Shapes.Role.Y };
				for (int r = 0; r < roles.length; r++) {
					for (Register register : registers[r]) {
						if (register != null && PcodeShapes.writesRegister(i, register)) {
							held.remove(roles[r]);
						}
					}
				}
			}
		}
	}

	private void load(Instruction i, W65816Shapes.Role role) {
		Address from = operand(i);
		held.put(role, from == null ? null
				: new Value[] { new Value(Kind.MEMORY, from.getOffset(), null),
					new Value(Kind.MEMORY, from.getOffset() + 1, null) });
	}

	/** Notes where a result goes; when all of it is in one place, that is a variable of its type. */
	private void store(Instruction i, W65816Shapes.Role role) {
		Value[] bytes = held.get(role);
		Address to = operand(i);
		if (bytes == null || to == null || bytes[0] == null || bytes[0].kind() != Kind.RESULT) {
			return;
		}
		stored.put((int) bytes[0].n(), to);
		Function call = bytes[0].call();
		Address first = stored.get(0);
		int size = call.getReturn().getLength();
		if (first == null) {
			return;
		}
		for (int at = 0; at < size; at += 2) {
			Address part = stored.get(at);
			if (part == null || part.getOffset() != first.getOffset() + at) {
				return;
			}
		}
		claims.add(new Claim(first, call.getReturnType(), null, false));
	}

	/** The one address in memory that {@code i}'s absolute operand was found to be, or null. */
	private Address operand(Instruction i) {
		Address found = null;
		for (Reference r : i.getReferencesFrom()) {
			if (!r.isMemoryReference() || r.getReferenceType().isFlow()) {
				continue;
			}
			if (found != null || !r.getToAddress().getAddressSpace().equals(space)) {
				return null;
			}
			found = r.getToAddress();
		}
		return found;
	}

	private void call(Function callee) {
		for (Parameter p : callee.getParameters()) {
			if (p.getVariableStorage().isStackStorage()) {
				argument(p, p.getVariableStorage().getStackOffset() - FIRST_ARGUMENT);
			}
		}
		int arguments = W65816DeclaredCall.argumentBytes(program, callee.getEntryPoint());
		int results = W65816DeclaredCall.resultBytes(program, callee.getEntryPoint());
		for (int b = 0; b < arguments + results; b++) {
			pop();
		}
		for (int b = results - 1; b >= 0; b--) {
			stack.add(new Value(Kind.RESULT, b, callee));
		}
		held.clear();
		stored.clear();
	}

	private void argument(Parameter p, int depth) {
		int size = p.getLength();
		int low = stack.size() - 1 - depth;
		if (depth < 0 || size > 4 || low - size + 1 < 0) {
			return;
		}
		Value first = stack.get(low);
		if (first == null || first.kind() == Kind.RESULT) {
			return;
		}
		long number = 0;
		for (int b = 0; b < size; b++) {
			Value v = stack.get(low - b);
			if (v == null || v.kind() != first.kind() ||
				(v.kind() == Kind.MEMORY && v.n() != first.n() + b)) {
				return;
			}
			number |= v.n() << (8 * b);
		}
		if (first.kind() == Kind.MEMORY) {
			claims.add(new Claim(space.getAddress(first.n()), p.getDataType(), p.getName(), false));
		}
		else if (p.getDataType() instanceof Pointer pointer && number > 0 &&
			number <= space.getMaxAddress().getOffset()) {
			claims.add(
				new Claim(space.getAddress(number), pointer.getDataType(), p.getName(), true));
		}
	}

	private static boolean isZero(Instruction i, Register flag) {
		BigInteger v = flag == null ? null : i.getValue(flag, false);
		return v != null && v.signum() == 0;
	}

	private static int opcode(Instruction i) {
		try {
			return i.getByte(0) & 0xFF;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}
}
