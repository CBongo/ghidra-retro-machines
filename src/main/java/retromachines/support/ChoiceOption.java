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

import java.awt.Component;
import java.util.List;

import docking.widgets.combobox.GComboBox;
import ghidra.app.util.AddressFactoryService;
import ghidra.app.util.importer.options.StringOption;

/**
 * A loader option whose value is one of a few strings, shown in the import dialog as a drop-down list
 * (bead grm-1.11.34).
 *
 * <p>The value stays the short string a headless import gives; the list shows a label for it. The
 * option does not check the value, because a headless import never shows the list: the loader does.
 */
public class ChoiceOption extends StringOption {

	/**
	 * One entry of the list.
	 *
	 * @param value the option's value when it is chosen
	 * @param label what the list shows
	 */
	public record Choice(String value, String label) {
		/** The label: what a combo box shows. */
		@Override
		public String toString() {
			return label;
		}
	}

	private final List<Choice> choices;

	/**
	 * Creates an option with a drop-down list.
	 *
	 * @param name the option name shown in the import dialog
	 * @param value the initial value
	 * @param arg the command-line argument for headless imports
	 * @param description the import dialog tooltip
	 * @param choices the entries, in the order to show them
	 */
	public ChoiceOption(String name, String value, String arg, String description,
			List<Choice> choices) {
		super(name, value, arg, null, null, false, description);
		this.choices = List.copyOf(choices);
	}

	/** The list, with the entry of the current value selected; none when it is not in the list. */
	@Override
	public Component getCustomEditorComponent(AddressFactoryService addressFactoryService) {
		GComboBox<Choice> box = new GComboBox<>(choices.toArray(new Choice[0]));
		box.setSelectedItem(choices.stream()
				.filter(c -> c.value().equals(getValue()))
				.findFirst()
				.orElse(null));
		box.setToolTipText(getDescription());
		box.addActionListener(e -> {
			if (box.getSelectedItem() instanceof Choice c) {
				setValue(c.value());
			}
		});
		return box;
	}

	/** Returns an independent copy that offers the same choices. */
	@Override
	public ChoiceOption copy() {
		return new ChoiceOption(getName(), getValue(), getArg(), getDescription(), choices);
	}
}
