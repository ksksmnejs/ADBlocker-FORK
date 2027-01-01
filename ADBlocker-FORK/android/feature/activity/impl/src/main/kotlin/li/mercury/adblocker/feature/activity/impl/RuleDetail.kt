/*
 * Copyright (C) 2026 Mercury Li
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

package li.mercury.adblocker.feature.activity.impl

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import li.mercury.adblocker.core.data.FilterCatalog
import li.mercury.adblocker.core.model.RuleSource

/** Everything the recorded check knows about the rule that answered. */
@Composable
internal fun RuleDetailDialog(state: RequestUiState, onDismiss: () -> Unit) {
    val source = state.displayedRuleSource
    val name = when (source) {
        RuleSource.UserRules -> stringResource(R.string.feature_activity_my_rules)
        is RuleSource.List -> FilterCatalog.title(source.url, state.listTitle)
        null -> null
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.feature_activity_rule_detail)) },
        text = {
            SelectionContainer {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    state.displayedRule?.let { Text(it, style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace)) }
                    name?.let { Text(stringResource(R.string.feature_activity_rule_detail_source) + ": " + it, style = MaterialTheme.typography.bodySmall) }
                    (source as? RuleSource.List)?.url?.removePrefix("local://")?.let {
                        Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    state.request?.generation?.let {
                        Text(stringResource(R.string.feature_activity_rule_detail_generation) + ": " + it, style = MaterialTheme.typography.bodySmall)
                    }
                    state.app?.label?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(android.R.string.ok)) }
        },
    )
}
// fork-build: rule detail (v2)
