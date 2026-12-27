package retromachines.descriptor;

import java.io.IOException;

import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

/**
 * The types of a program's machine descriptor, by name, from its {@code .gdt} archive. The archive is
 * unpacked when it is opened, which is slow, so that waits for the first name: most rounds of
 * analysis have none.
 */
public final class DescriptorTypes implements AutoCloseable {
	private final Program program;
	private FileDataTypeManager archive;
	private boolean opened;

	/** The types of {@code program}'s descriptor; opens nothing yet. */
	public DescriptorTypes(Program program) {
		this.program = program;
	}

	/** The {@code types:} entry {@code name}, or null when there is none or no archive. */
	public DataType get(String name) {
		if (!opened) {
			opened = true;
			archive = open(program);
		}
		return archive == null ? null : archive.getDataType(CategoryPath.ROOT, name);
	}

	@Override
	public void close() {
		if (archive != null) {
			archive.close();
		}
	}

	private static FileDataTypeManager open(Program program) {
		try {
			String path = DescriptorHints.programInfoString(program, DescriptorHints.MAP_PATH_PROPERTY);
			if (path == null || path.isBlank()) {
				return null;
			}
			return DescriptorResources.openGdt(path.endsWith(".map")
					? path.substring(0, path.length() - 4) + ".gdt" : path + ".gdt");
		}
		catch (IOException | RuntimeException e) {
			Msg.warn(DescriptorTypes.class, "the descriptor's types could not be opened", e);
			return null; // the caller does without the type
		}
	}
}
