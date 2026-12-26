package retromachines.cbm;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.List;
import java.util.function.IntUnaryOperator;
import java.util.stream.Collectors;

import org.junit.Test;

/** {@link C64LiveCode} on memory made here (bead grm-5c93.13). */
public class C64LiveCodeTest {

	private final byte[] ram = new byte[0x10000];
	private final IntUnaryOperator all = at -> at < 0 || at > 0xFFFF ? -1 : ram[at] & 0xFF;

	private void put(int at, int... bytes) {
		for (int b : bytes) {
			ram[at++] = (byte) b;
		}
	}

	private static String text(List<C64LiveCode.Place> places) {
		return places.stream().map(p -> String.format("%s=%04X", p.label(), p.address()))
				.collect(Collectors.joining(" "));
	}

	/** $1000 calls $2000, which pushed a register and called $3000, where the snapshot is. */
	private void twoCalls() {
		put(0x1000, 0x20, 0x00, 0x20, 0x60);       // JSR $2000 / RTS
		put(0x2000, 0x48, 0x20, 0x00, 0x30, 0x68, 0x60); // PHA / JSR $3000 / PLA / RTS
		put(0x3000, 0xEA, 0x60);
		put(0x1FA, 0x03, 0x20, 0x77, 0x02, 0x10);  // $2004-1, the pushed A, $1003-1
	}

	@Test
	public void findsCallsAcrossPushedRegisters() {
		twoCalls();
		List<C64LiveCode.Place> places = C64LiveCode.calls(all, 0xF9);
		assertEquals("stack_ret_1=2004 stack_callee_1=3000 stack_ret_2=1003 stack_callee_2=2000",
			text(places));
		assertFalse("the middle of a routine", places.get(0).function());
		assertTrue(places.get(1).function());
	}

	@Test
	public void aCallWhoseTargetWasOverwrittenIsStale() {
		twoCalls();
		put(0x2000, 0x00); // BRK
		assertEquals("stack_ret_1=2004 stack_callee_1=3000", text(C64LiveCode.calls(all, 0xF9)));
	}

	@Test
	public void aCallIntoRomGivesOnlyTheReturnAddress() {
		put(0x1000, 0x20, 0xCF, 0xFF, 0x60); // JSR $FFCF
		put(0x1FE, 0x02, 0x10);
		assertEquals("stack_ret_1=1003",
			text(C64LiveCode.calls(at -> at >= 0xE000 ? -1 : all.applyAsInt(at), 0xFD)));
	}

	@Test
	public void valuesBelowTheStackPointerAreNotCalls() {
		twoCalls();
		assertEquals("stack_ret_1=1003 stack_callee_1=2000", text(C64LiveCode.calls(all, 0xFB)));
		assertEquals("", text(C64LiveCode.calls(all, 0xFF)));
	}

	@Test
	public void handlersAreTheProgramsOwn() {
		put(0x314, 0x31, 0xEA, 0, 0, 0x00, 0x40); // the KERNAL's IRQ, the program's NMI
		put(0xEA31, 0x60);
		put(0x4000, 0x40); // RTI
		put(0xFFFE, 0x00, 0x50);
		put(0x5000, 0x48, 0x68, 0x40);
		put(0xFFFA, 0x00, 0x60); // names a BRK
		assertEquals("nmi_0318=4000 irq_fffe=5000", text(C64LiveCode.handlers(all)));
		assertEquals("nmi_0318=4000",
			text(C64LiveCode.handlers(at -> at >= 0xE000 ? -1 : all.applyAsInt(at))));
	}
}
