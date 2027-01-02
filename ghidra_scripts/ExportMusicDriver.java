// Writes what the analysis knows of a music driver as JSON (music-driver/v1), for programs that
// extract the music, such as game-music-extraction (bead grm-m36q.33): the opcodes with what each
// does, fades and slides, which bytes are notes, the timers, what is kept for each voice, and the
// commands of every stream that was found. It has facts about the code only, and lists what is not
// worked out under "gaps". Run it after the auto-analysis; the program is not changed.
//
// For documentation to read, use DocumentInterpreter.java.
//
// Headless:  -postScript ExportMusicDriver.java <file.json>
//
//@category RetroMachines
//@menupath Tools.Retro Machines.Export Music Driver

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import ghidra.app.script.GhidraScript;

import retromachines.dispatch.DriverProfile;

public class ExportMusicDriver extends GhidraScript {

	@Override
	protected void run() throws Exception {
		if (currentProgram == null) {
			printerr("no program is open");
			return;
		}
		String[] args = getScriptArgs();
		File file;
		if (args.length > 0) {
			file = new File(args[0]);
		}
		else if (isRunningHeadless()) {
			printerr("give the file to write, such as driver.json");
			return;
		}
		else {
			file = askFile("Export Music Driver", "Write");
			if (file.exists() && !askYesNo("Export Music Driver",
				file + " exists. Replace it?")) {
				return;
			}
		}
		String text = DriverProfile.of(currentProgram, monitor);
		if (text == null) {
			printerr("no interpreter found");
			return;
		}
		Files.writeString(file.toPath(), text, StandardCharsets.UTF_8);
		println("wrote " + file);
	}
}
