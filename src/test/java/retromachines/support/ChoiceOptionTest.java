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
package retromachines.support;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.util.List;

import javax.swing.JComboBox;

import org.junit.Test;

/** {@link ChoiceOption} (bead grm-1.11.34). */
public class ChoiceOptionTest {

	private static ChoiceOption option(String value) {
		return new ChoiceOption("Machine", value, "-loader-machine", "which one",
			List.of(new ChoiceOption.Choice("", "Auto"), new ChoiceOption.Choice("a", "Machine A")));
	}

	@Test
	public void choosingSetsTheValueAndTheCopyKeepsTheList() {
		ChoiceOption copy = option("").copy();
		JComboBox<?> box = (JComboBox<?>) copy.getCustomEditorComponent(null);
		assertEquals("Auto", box.getSelectedItem().toString());
		assertEquals(2, box.getItemCount());
		box.setSelectedIndex(1);
		assertEquals("a", copy.getValue());
		assertEquals("-loader-machine", copy.getArg());
		assertEquals("which one", box.getToolTipText());
	}

	@Test
	public void aValueThatIsNotInTheListIsKeptUntilTheUserChooses() {
		ChoiceOption option = option("other");
		JComboBox<?> box = (JComboBox<?>) option.getCustomEditorComponent(null);
		assertNull(box.getSelectedItem());
		assertEquals("other", option.getValue());
	}
}
