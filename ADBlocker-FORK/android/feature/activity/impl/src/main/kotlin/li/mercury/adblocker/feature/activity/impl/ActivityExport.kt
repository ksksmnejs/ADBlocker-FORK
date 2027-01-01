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

import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import li.mercury.adblocker.core.model.RequestEvent
import java.time.Instant

/** What the recording knows, as one JSON value for offline analysis. */
internal fun activityExportText(events: List<RequestEvent>, dropped: Long): String = buildString {
    append("{\n")
    append("  \"exported_at\": ").append(quote(Instant.now().toString())).append(",\n")
    append("  \"events\": ").append(events.size).append(",\n")
    append("  \"dropped\": ").append(dropped).append(",\n")
    append("  \"note\": ").append(quote("Contains host names and package names. Redact before sharing.")).append(",\n")
    append("  \"records\": [\n")
    events.forEachIndexed { index, e ->
        append("    {")
        append("\"id\": ").append(e.id).append(", ")
        append("\"time\": ").append(quote(e.time.toString())).append(", ")
        append("\"app\": ").append(quote(e.packageName)).append(", ")
        append("\"verdict\": ").append(quote(e.verdict.name)).append(", ")
        append("\"host\": ").append(quote(e.host)).append(", ")
        append("\"url\": ").append(e.url?.let(::quote) ?: "null").append(", ")
        append("\"kind\": ").append(e.kind?.let(::quote) ?: "null").append(", ")
        append("\"stage\": ").append(e.stage?.name?.let(::quote) ?: "null").append(", ")
        append("\"generation\": ").append(e.generation?.let(::quote) ?: "null").append(", ")
        append("\"matched_rule\": ").append(e.matchedRule?.let(::quote) ?: "null").append(", ")
        append("\"dns\": ").append(
            e.dns?.let { d ->
                "{" + "\"transport\": " + quote(d.transport.name) + ", " +
                    "\"query_type\": " + d.queryType + ", " +
                    "\"outcome\": " + quote(d.outcome.name) + ", " +
                    "\"elapsed_ms\": " + d.elapsedMs + ", " +
                    "\"rcode\": " + (d.rcode?.toString() ?: "null") + "}"
            } ?: "null",
        )
        append("}").append(if (index == events.lastIndex) "\n" else ",\n")
    }
    append("  ]\n}\n")
}

private fun quote(value: String): String = buildString {
    append('"')
    value.forEach { c ->
        when (c) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (c < ' ') append("\\u%04x".format(c.code)) else append(c)
        }
    }
    append('"')
}

/** Writes the current recording to a document the user picks. */
@Composable
internal fun rememberActivityExport(events: List<RequestEvent>, dropped: Long): () -> Unit {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val create = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val text = activityExportText(events, dropped)
        scope.launch {
            withContext(Dispatchers.IO) { write(context, uri, text) }
        }
    }
    return { create.launch("adblocker-activity-${System.currentTimeMillis()}.json") }
}

private fun write(context: Context, uri: android.net.Uri, text: String) {
    context.contentResolver.openOutputStream(uri)?.use { stream ->
        stream.write(text.toByteArray(Charsets.UTF_8))
    }
}
// fork-build: activity export (v2)
