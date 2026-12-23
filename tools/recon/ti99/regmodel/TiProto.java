// Decompiles the routines of asm.py in each register mode (bead grm-1.12.1). Run by run.sh.
import ghidra.app.script.GhidraScript; import ghidra.app.decompiler.*; import ghidra.program.model.address.*; import ghidra.program.model.lang.*; import ghidra.program.model.listing.*; import ghidra.program.model.symbol.*; import java.math.BigInteger; import java.nio.file.*; import java.util.*;
public class TiProto extends GhidraScript { void set(ProgramContext pc, String r, Address x, int v) throws Exception { pc.setValue(pc.getRegister(r), x, x.add(1), BigInteger.valueOf(v)); }
 public void run() throws Exception {
  String[] a = getScriptArgs(); Map<String, Address> lab = new LinkedHashMap<>(); for (String l : Files.readAllLines(Path.of(a[0]))) lab.put(l.split(" ")[0], toAddr(Long.parseLong(l.split(" ")[1], 16)));
  List<String> fns = List.of("main", "copy", "sum", "nest", "alias", "wsub", "lowb", "scan", "disp"); ProgramContext pc = currentProgram.getProgramContext(); Register wm = pc.getRegister("wmode"), cw = pc.getRegister("cwp"), wp = pc.getRegister("WP");
  createMemoryBlock("LOW", toAddr(0x2000), null, 0x2000, false); createMemoryBlock("PAD", toAddr(0x8300), null, 0x100, false); 
  Address lo = currentProgram.getMinAddress(), hi = toAddr(0xA000 + Integer.parseInt(a[1]) - 1);
  for (String mode : a[2].split("_")) { int m = mode.charAt(0) - '0'; boolean assume = mode.endsWith("w");
    clearListing(lo, hi); for (String f : fns) { Function g = getFunctionAt(lab.get(f)); if (g != null) removeFunction(g); }
    pc.setValue(wm, lo, hi, BigInteger.valueOf(m)); pc.setValue(cw, lo, hi, BigInteger.valueOf(0x8300)); pc.setValue(cw, lab.get("wsub"), lab.get("lowb").subtract(1), BigInteger.valueOf(0x8320));
    if (assume) { pc.setValue(wp, lo, hi, BigInteger.valueOf(0x8300)); pc.setValue(wp, lab.get("wsub"), lab.get("lowb").subtract(1), BigInteger.valueOf(0x8320)); }
    println("######## MODE " + mode);
    if (mode.endsWith("a")) { Address al = lab.get("alias"); set(pc, "sal", al.add(6), 1); set(pc, "sar", al.add(6), 1); set(pc, "dal", al.add(12), 1); set(pc, "dar", al.add(12), 2); set(pc, "sal", lab.get("lowb"), 1); set(pc, "sab", lab.get("lowb"), 3); Address sc = lab.get("scan"); pc.setValue(wm, sc.add(6), sc.add(13), BigInteger.valueOf(3)); disassemble(sc.add(6)); println("ctx LWPI2: " + pc.getValue(wm, sc.add(10), false) + " after: " + pc.getValue(wm, sc.add(18), false)); }
    for (String f : fns) { disassemble(lab.get(f)); createFunction(lab.get(f), f); }
    for (String c : List.of("c0","c1","c2","c3")) disassemble(lab.get(c));
    if (m == 0 && !assume) { InstructionIterator it = currentProgram.getListing().getInstructions(true); StringBuilder sb = new StringBuilder(); while (it.hasNext()) { Instruction i = it.next(); sb.append(i.getAddress() + " " + i + "\n"); } println(sb.toString()); }
    DecompInterface d = new DecompInterface(); if (!d.openProgram(currentProgram)) println("OPEN: " + d.getLastMessage());
    for (String f : fns) { DecompileResults r = d.decompileFunction(getFunctionAt(lab.get(f)), 30, monitor); println("--- " + f + "\n" + (r.getDecompiledFunction() == null ? "ERR " + r.getErrorMessage() + " | " + d.getLastMessage() : r.getDecompiledFunction().getC())); } d.dispose(); } } }
