package retromachines.w65816;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

/**
 * What a call to a function that has no code does, as declared on the function (bead grm-1.10.16):
 * an Apple IIgs system function, made by {@link W65816SystemCallAnalyzer}. Its stack purge is the 3
 * bytes of the {@code JSL}'s return address and its arguments. Its calling convention says that D and
 * DBR survive, and how many bytes of result it writes just above the arguments, where the caller
 * made room. The analyses that follow code into a callee ask here first.
 */
public final class W65816DeclaredCall {

	/** Bytes of the return address a {@code JSL} pushes. */
	static final int RETURN_ADDRESS = 3;
	/** Followed by the result's size: 2, 4, 6, 8 or 10 (w65816.cspec). */
	private static final String RESULT_CONVENTION = "__system_call_r";

	private W65816DeclaredCall() {
	}

	/** The convention of a system function with {@code results} bytes of result. */
	static String convention(int results) {
		return results == 0 ? W65816DataBankAnalyzer.DP_DBR_PRESERVED : RESULT_CONVENTION + results;
	}

	/** The argument bytes a call to {@code target} takes off the stack, or -1 if not declared. */
	public static int argumentBytes(Program program, Address target) {
		Function f = program.getFunctionManager().getFunctionAt(target);
		if (f == null || !f.isStackPurgeSizeValid() || f.getStackPurgeSize() < RETURN_ADDRESS) {
			return -1;
		}
		String convention = f.getCallingConventionName();
		boolean declared = W65816DataBankAnalyzer.DP_DBR_PRESERVED.equals(convention) ||
			convention.startsWith(RESULT_CONVENTION);
		if (!declared ||
			program.getListing().getInstructionAt(target) != null) {
			return -1;
		}
		return f.getStackPurgeSize() - RETURN_ADDRESS;
	}

	/** Where the result of a call to {@code target} starts, from SP at the function's entry. */
	static int resultOffset(Program program, Address target) {
		return program.getFunctionManager().getFunctionAt(target).getStackPurgeSize() + 1;
	}

	/** The bytes on top of the caller's stack that a call to {@code target} has written. */
	static int resultBytes(Program program, Address target) {
		Function f = program.getFunctionManager().getFunctionAt(target);
		String convention = f == null ? "" : f.getCallingConventionName();
		return convention.startsWith(RESULT_CONVENTION)
				? Integer.parseInt(convention.substring(RESULT_CONVENTION.length()))
				: 0;
	}
}
