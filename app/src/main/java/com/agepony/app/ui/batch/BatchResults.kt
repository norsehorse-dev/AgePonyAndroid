package com.agepony.app.ui.batch

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.agepony.app.R
import com.agepony.app.ui.components.ListDivider
import com.agepony.app.ui.components.OneLineValue
import com.agepony.app.ui.components.SwitchRow
import com.agepony.app.ui.theme.AgeStatus

//
// The results list of a batch run (5.2.0 items 8 and 9), shared by Re-encrypt and Verify: a
// count line, a switch that narrows the list to the failures, and one row per file with the
// same sentence the single-file flow would show. Nothing here is kept once the screen closes.
//

enum class BatchTone { GOOD, BAD, NOTE }

/**
 * One row. [title] is the file's name with its folders, [detail] a whole sentence. [action], when
 * set, makes the row tappable and is shown under the detail in the accent color.
 */
class BatchRow(
    val id: Int,
    val title: String,
    val detail: String,
    val tone: BatchTone,
    val action: String? = null,
    val onClick: (() -> Unit)? = null,
)

/**
 * The list. [header] sits above the count line (the verdict panel), [footer] under the last row
 * (retry, start again). Scrolls as one list, so a run of thousands of files stays cheap.
 */
@Composable
fun BatchResultList(
    summary: String,
    rows: List<BatchRow>,
    modifier: Modifier = Modifier,
    header: @Composable () -> Unit = {},
    footer: @Composable () -> Unit = {},
) {
    var failedOnly by rememberSaveable { mutableStateOf(false) }
    val anyFailed = rows.any { it.tone == BatchTone.BAD }
    val shown = if (failedOnly && anyFailed) rows.filter { it.tone == BatchTone.BAD } else rows

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 24.dp, vertical = 24.dp),
    ) {
        item(key = "header") {
            Column(Modifier.fillMaxWidth()) {
                header()
                Text(
                    summary,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 12.dp, bottom = 4.dp),
                )
                if (anyFailed) {
                    SwitchRow(
                        title = stringResource(R.string.batch_failed_only),
                        checked = failedOnly,
                        onCheckedChange = { failedOnly = it },
                    )
                }
                ListDivider()
            }
        }
        items(shown, key = { it.id }) { row ->
            BatchResultRow(row)
            ListDivider()
        }
        item(key = "footer") {
            Column(Modifier.fillMaxWidth().padding(top = 8.dp)) { footer() }
        }
    }
}

@Composable
private fun BatchResultRow(row: BatchRow) {
    val click = row.onClick
    Column(
        Modifier
            .fillMaxWidth()
            .then(if (click != null) Modifier.clickable(role = Role.Button, onClick = click) else Modifier)
            .padding(vertical = 10.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                when (row.tone) {
                    BatchTone.GOOD -> Icons.Filled.CheckCircle
                    BatchTone.BAD -> Icons.Filled.Warning
                    BatchTone.NOTE -> Icons.Filled.Info
                },
                contentDescription = null,
                tint = when (row.tone) {
                    BatchTone.GOOD -> AgeStatus.colors.success
                    BatchTone.BAD -> AgeStatus.colors.failure
                    BatchTone.NOTE -> MaterialTheme.colorScheme.onSurfaceVariant
                },
                modifier = Modifier.size(16.dp),
            )
            OneLineValue(
                row.title,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.padding(start = 8.dp),
            )
        }
        Text(
            row.detail,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 2.dp),
        )
        if (row.action != null) {
            Text(
                row.action,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.padding(top = 4.dp),
            )
        }
    }
}
