package retromachines.apple2;

import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

import com.google.gson.JsonObject;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.LoaderTier;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;

import retromachines.descriptor.AbstractDescriptorProgramLoader;
import retromachines.descriptor.DescriptorResources;
import retromachines.support.RetroAnalysisDefaults;

/**
 * Apple IIgs OMF load files (bead grm-1.10.14): each segment placed by {@link OmfPlacement} into
 * the {@code apple2gs} memory map with its relocations applied, a reference per relocation, and
 * the entry point in native mode with 16-bit A, X and Y. Format: {@link OmfFile}.
 */
public class AppleOmfLoader extends AbstractDescriptorProgramLoader {

	/** The loader name shown by Ghidra. */
	public static final String NAME = "Apple IIgs OMF";

	private static final String LANGUAGE_ID = "65816:LE:24:retro";
	private static final long MAX_FILE = 0x1000000;
	/** ProDOS types of OMF load files: S16 ($B3) through the desk accessory and tool types. */
	private static final int FIRST_TYPE = 0xB3;
	private static final int LAST_TYPE = 0xBE;
	/** The last type whose file starts with code: S16, EXE and the two kinds of init file. */
	private static final int LAST_PROGRAM_TYPE = 0xB7;

	/** Creates the loader. */
	public AppleOmfLoader() {
	}

	@Override
	public String getName() {
		return NAME;
	}

	@Override
	protected String getMapPath() {
		return AppleProgramLoader.Machine.IIGS.mapPath();
	}

	@Override
	protected String getMachineId() {
		return AppleProgramLoader.Machine.IIGS.id;
	}

	/** Ahead of loaders that only find a plausible header: this file declares its type. */
	@Override
	public LoaderTier getTier() {
		return LoaderTier.SPECIALIZED_TARGET_LOADER;
	}

	@Override
	public int getTierPriority() {
		return 30;
	}

	/** True when the file declares an OMF load type and starts with an OMF header. */
	static boolean claims(ByteProvider provider) throws IOException {
		int type = AppleProgramFile.declaredType(provider);
		if (type < FIRST_TYPE || type > LAST_TYPE || provider.length() > MAX_FILE) {
			return false;
		}
		byte[] data = dataFork(provider);
		return data.length >= 0x2C &&
			OmfFile.looksLikeOmf(java.util.Arrays.copyOf(data, 0x2C), data.length);
	}

	/** The OMF bytes: the AppleSingle data fork, else the whole file. */
	private static byte[] dataFork(ByteProvider provider) throws IOException {
		long[] span = AppleProgramFile.dataSpan(provider);
		return span == null ? provider.readBytes(0, provider.length())
				: provider.readBytes(span[0], span[1]);
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		if (claims(provider)) {
			String language = LANGUAGE_ID;
			try {
				language = DescriptorResources.resolveLanguageId(
					DescriptorResources.loadMap(getMapPath()), LANGUAGE_ID);
			}
			catch (IOException e) {
				// keep the fallback; load() reports the real error
			}
			specs.add(new LoadSpec(this, 0, new LanguageCompilerSpecPair(language, "default"),
				true));
		}
		return specs;
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		MessageLog log = settings.log();
		OmfFile file = OmfFile.parse(dataFork(settings.provider()));
		OmfPlacement.Result result = OmfPlacement.place(file);
		if (result.segments().isEmpty()) {
			throw new IOException("OMF: no segment with bytes to place");
		}
		Map<String, RomSource> romPaths = readRomPaths(settings);
		JsonObject map = loadMap();
		RetroAnalysisDefaults.apply(program, log, getName());

		// The patched segment images, back to back, back the carved blocks.
		List<SourceSpan> spans = new ArrayList<>();
		int total = result.segments().stream().mapToInt(p -> p.image().length).sum();
		byte[] image = new byte[total];
		int at = 0;
		for (OmfPlacement.Placed p : result.segments()) {
			System.arraycopy(p.image(), 0, image, at, p.image().length);
			spans.add(new SourceSpan(p.address(), p.image().length, at));
			at += p.image().length;
		}
		spans.sort((a, b) -> Long.compare(a.start(), b.start()));
		List<PrgSlice> slices = planSlices(map, spans, "Apple IIgs OMF segment");

		FileDataTypeManager gdtMgr = null;
		try {
			gdtMgr = openGdt();
		}
		catch (IOException e) {
			log.appendMsg("Failed to open " + getGdtPath() + ": " + e.getMessage());
		}
		try (ByteProvider patched = new ByteArrayProvider(settings.provider().getName(), image)) {
			AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
			buildImage(program, patched, map, gdtMgr, romPaths, slices, true, log);
			applySymbolSets(program, space, map, settings, log);
			nameSegments(program, space, result, log);
			relocations(program, space, result, log);
			if (AppleProgramFile.declaredType(settings.provider()) <= LAST_PROGRAM_TYPE) {
				entries(program, space, result, log);
			}
			else {
				log.appendMsg("This kind of file (desk accessory, tool set, driver) starts with a " +
					"table, not with code, so no entry point is marked");
			}
			result.notes().forEach(log::appendMsg);
			saveRomPreferences(settings);
		}
		finally {
			if (gdtMgr != null) {
				gdtMgr.close();
			}
		}
	}

	private static void nameSegments(Program program, AddressSpace space,
			OmfPlacement.Result result, MessageLog log) {
		for (OmfPlacement.Placed p : result.segments()) {
			OmfFile.Segment s = p.segment();
			Address start = space.getAddress(p.address());
			MemoryBlock block = program.getMemory().getBlock(start);
			String name = "SEG" + s.number() + (s.name().isEmpty() ? ""
					: "_" + s.name().replaceAll("[^A-Za-z0-9_~.]", "_"));
			try {
				if (block != null && block.getStart().equals(start)) {
					block.setName(name);
					block.setComment(String.format("OMF segment %d \"%s\" type $%02X%s", s.number(),
						s.name(), s.type(), s.dynamic() ? ", dynamic" : ""));
				}
			}
			catch (Exception e) {
				log.appendMsg("Failed to name segment " + s.number() + ": " + e.getMessage());
			}
		}
	}

	/**
	 * A relocation-table row and a reference per patch. A 3-byte patch right after a JSL or JML
	 * opcode gets a flow reference from the instruction; any other gets a data reference from the
	 * patched bytes. A target that is a jump-table entry also gets a reference to the dynamic
	 * segment's routine; the bytes still name the jump table, as on the machine before loading.
	 */
	private static void relocations(Program program, AddressSpace space,
			OmfPlacement.Result result, MessageLog log) {
		ReferenceManager refs = program.getReferenceManager();
		for (OmfPlacement.Fixup f : result.fixups()) {
			Address at = space.getAddress(f.source().address() + f.offset());
			Address to = space.getAddress(f.target() & 0xFFFFFF);
			byte[] before = f.source().segment().image();
			byte[] original = java.util.Arrays.copyOfRange(before, f.offset(),
				f.offset() + f.size());
			program.getRelocationTable()
					.add(at, Relocation.Status.APPLIED, f.shift(), new long[] { f.target() },
						original, null);
			int opcode = f.offset() > 0 && f.size() == 3 && f.shift() == 0
					? before[f.offset() - 1] & 0xFF : -1;
			Address from = at;
			RefType type = RefType.DATA;
			if (opcode == 0x22 || opcode == 0x5C) {
				from = at.subtract(1);
				type = opcode == 0x22 ? RefType.UNCONDITIONAL_CALL : RefType.UNCONDITIONAL_JUMP;
			}
			refs.addMemoryReference(from, to, type, SourceType.IMPORTED, 0);
			long real = OmfPlacement.throughJumpTable(result, f.target());
			if (real >= 0) {
				Address target = space.getAddress(real);
				refs.addMemoryReference(from, target, type, SourceType.IMPORTED, 0);
				try {
					program.getListing()
							.setComment(from, CommentType.EOL,
								"dynamic segment call through the jump table to " + target);
				}
				catch (Exception e) {
					log.appendMsg("Failed to comment " + from + ": " + e.getMessage());
				}
			}
		}
	}

	private void entries(Program program, AddressSpace space, OmfPlacement.Result result,
			MessageLog log) {
		OmfPlacement.Placed main = null;
		for (OmfPlacement.Placed p : result.segments()) {
			if (p.segment().type() == OmfFile.TYPE_CODE && !p.segment().dynamic()) {
				main = p;
				break;
			}
		}
		if (main == null) {
			main = result.segments().get(0);
		}
		for (OmfPlacement.Placed p : result.segments()) {
			boolean init = p.segment().type() == OmfFile.TYPE_INIT;
			if (!p.equals(main) && !init) {
				continue;
			}
			String name = p.equals(main) ? "entry" : "init_" + p.segment().number();
			Address entry = space.getAddress(p.address() + p.segment().entry());
			try {
				// Native mode, 16-bit A, X and Y (0 in ctx_EF/MF/XF).
				for (String register : new String[] { "ctx_EF", "ctx_MF", "ctx_XF", "ctx_DF" }) {
					Register r = program.getRegister(register);
					program.getProgramContext().setValue(r, entry, entry, BigInteger.ZERO);
				}
				program.getSymbolTable().createLabel(entry, name, SourceType.IMPORTED);
				program.getSymbolTable().addExternalEntryPoint(entry);
				markAsFunction(program, name, entry);
			}
			catch (Exception e) {
				log.appendMsg("Failed to set entry point " + entry + ": " + e.getMessage());
			}
		}
	}
}
