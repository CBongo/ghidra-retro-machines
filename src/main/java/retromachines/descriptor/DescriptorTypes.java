package retromachines.descriptor;

import java.io.IOException;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.data.StandAloneDataTypeManager;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

/**
 * The types of a program's machine descriptor, by name, from its {@code .gdt} archive.
 * <p>
 * An archive is read once in a process and its types stay in memory (bead grm-1.10.53). Each open
 * takes a lock that all of the user's Ghidra processes share, and analyzers ask for types in every
 * round of analysis: six headless imports at once spent most of their time waiting for it. The file
 * is closed again at once, so nothing holds it.
 */
public final class DescriptorTypes {

	/** The types of each archive read so far, by its path. */
	private static final Map<String, DataTypeManager> LOADED = new HashMap<>();

	private final Program program;
	private DataTypeManager types;
	private boolean opened;

	/** The types of {@code program}'s descriptor; reads nothing yet. */
	public DescriptorTypes(Program program) {
		this.program = program;
	}

	/** The {@code types:} entry {@code name}, or null when there is none or no archive. */
	public DataType get(String name) {
		if (!opened) {
			opened = true;
			types = load(program);
		}
		return types == null ? null : types.getDataType(CategoryPath.ROOT, name);
	}

	private static DataTypeManager load(Program program) {
		try {
			String path = DescriptorHints.programInfoString(program, DescriptorHints.MAP_PATH_PROPERTY);
			if (path == null || path.isBlank()) {
				return null;
			}
			return load(path.endsWith(".map") ? path.substring(0, path.length() - 4) + ".gdt"
					: path + ".gdt");
		}
		catch (IOException | RuntimeException e) {
			Msg.warn(DescriptorTypes.class, "the descriptor's types could not be opened", e);
			return null; // the caller does without the type
		}
	}

	private static DataTypeManager load(String path) throws IOException {
		synchronized (LOADED) {
			DataTypeManager known = LOADED.get(path);
			if (known != null) {
				return known;
			}
			FileDataTypeManager archive = DescriptorResources.openGdt(path);
			try {
				StandAloneDataTypeManager copy =
					new StandAloneDataTypeManager(archive.getName(), archive.getDataOrganization());
				int id = copy.startTransaction("Copy");
				try {
					for (Iterator<DataType> i = archive.getAllDataTypes(); i.hasNext();) {
						copy.resolve(i.next(), DataTypeConflictHandler.DEFAULT_HANDLER);
					}
				}
				finally {
					copy.endTransaction(id, true);
				}
				LOADED.put(path, copy);
				return copy;
			}
			finally {
				archive.close();
			}
		}
	}
}
