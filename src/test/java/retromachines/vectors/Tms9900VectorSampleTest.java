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
package retromachines.vectors;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.util.List;

import org.junit.Test;

import retromachines.support.AbstractBundledLanguageTest;

/**
 * Runs the committed TMS9900 vector sample ({@code src/test/resources/tms9900-vectors/}) against
 * {@code tms9900-vector-baseline.txt} (bead grm-1.12.3). See {@link Tms9900VectorHarnessSupport}.
 *
 * <p>To write the baseline anew:
 * {@code gradlew test -Dgrm.tms9900.regenerateBaseline=true --tests '*Tms9900VectorSampleTest'}.
 */
public class Tms9900VectorSampleTest extends AbstractBundledLanguageTest {

	@Test
	public void sampleMatchesCommittedBaseline() throws Exception {
		File resources = new File(System.getProperty(MODULE_DIR_PROPERTY), "src/test/resources");
		File vectors = new File(resources, "tms9900-vectors");
		assertEquals("vector files in " + vectors, Tms9900VectorHarnessSupport.INSTRUCTIONS,
			VectorHarnessCommon.opcodeFilesIn(vectors).size());
		List<OpcodeBaseline> actual = new Tms9900VectorHarnessSupport().runAll(vectors);

		File baseline = new File(resources, "tms9900-vector-baseline.txt");
		if (Boolean.getBoolean("grm.tms9900.regenerateBaseline")) {
			Tms9900VectorHarnessSupport.writeBaseline(baseline, getClass().getSimpleName(), actual);
			return;
		}
		List<String> problems = OpcodeBaseline.compare(
			Tms9900VectorHarnessSupport.readBaseline(baseline), actual);
		assertTrue("baseline mismatch:\n" + String.join("\n", problems), problems.isEmpty());
	}
}
