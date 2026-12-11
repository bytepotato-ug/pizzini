package app.pizzini.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.pizzini.android.R

/**
 * Settings, FAQ: the help screen of `FAQView.swift` for Android. A "Basics" / "Advanced" switch at the top, then the sections under
 * their category headers. Nothing here opens a link or a window of its own: it is plain text in the secure activity. The choice of
 * "Advanced" lives in the saved state of the screen only (it survives turning the phone, not a restart): the app stores nothing
 * for a reading preference.
 *
 * [initialSection] is the deep link of the iOS screen (a banner's "i" button); nothing on Android uses it yet.
 */
@Composable
fun FaqScreen(onBack: () -> Unit, initialSection: FaqSection? = null) {
    var showAdvanced by rememberSaveable { mutableStateOf(initialSection?.advancedOnly == true) }
    val listState = rememberLazyListState()

    // The rows, in reading order. An advanced only section is not in the list while "Basics" is chosen.
    val rows: List<FaqRow> = buildList {
        add(FaqRow.Header)
        for (category in FaqCategory.entries) {
            val visible = category.sections.filter { showAdvanced || !it.advancedOnly }
            if (visible.isEmpty()) continue
            add(FaqRow.Category(category))
            visible.forEach { add(FaqRow.Section(it)) }
        }
    }
    LaunchedEffect(initialSection) {
        val target = initialSection ?: return@LaunchedEffect
        val index = rows.indexOfFirst { it is FaqRow.Section && it.section == target }
        if (index >= 0) listState.scrollToItem(index)
    }

    ScreenFrame(title = stringResource(FaqLabels.TITLE), onBack = onBack) {
        LazyColumn(Modifier.fillMaxSize(), state = listState, contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(20.dp)) {
            items(rows.size, key = { rows[it].key }) { i ->
                when (val row = rows[i]) {
                    FaqRow.Header -> LevelSwitch(showAdvanced) { showAdvanced = it }
                    is FaqRow.Category -> Text(stringResource(row.category.title), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold, modifier = Modifier.padding(top = 8.dp))
                    is FaqRow.Section -> SectionView(row.section, showAdvanced)
                }
            }
        }
    }
}

private sealed class FaqRow(val key: String) {
    data object Header : FaqRow("header")
    class Category(val category: FaqCategory) : FaqRow("category-${category.name}")
    class Section(val section: FaqSection) : FaqRow("section-${section.key}")
}

/** "Basics" and "Advanced": two buttons, the chosen one filled. No menu, no pop up. */
@Composable
private fun LevelSwitch(advanced: Boolean, onChange: (Boolean) -> Unit) {
    val label = stringResource(FaqLabels.DETAIL_LEVEL)
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(Modifier.fillMaxWidth().semantics { contentDescription = label }, horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            for (isAdvanced in listOf(false, true)) {
                val text = stringResource(if (isAdvanced) FaqLabels.ADVANCED else FaqLabels.BASICS)
                val chosen = advanced == isAdvanced
                val modifier = Modifier.weight(1f).semantics { selected = chosen }
                if (chosen) Button(onClick = { onChange(isAdvanced) }, modifier = modifier) { Text(text) } else OutlinedButton(onClick = { onChange(isAdvanced) }, modifier = modifier) { Text(text) }
            }
        }
        Text(
            stringResource(if (advanced) FaqLabels.ADVANCED_NOTE else FaqLabels.BASICS_NOTE),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun SectionView(section: FaqSection, showAdvanced: Boolean) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(stringResource(section.title), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        val body = section.body
        if (body != null) FaqText(stringResource(body), MaterialTheme.typography.bodyMedium, MaterialTheme.colorScheme.onSurface)
        val advanced = section.advanced
        if (showAdvanced && advanced != null) {
            if (body != null) Text(stringResource(FaqLabels.MORE_DETAIL), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))
            FaqText(stringResource(advanced), MaterialTheme.typography.bodyMedium, MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** An answer as paragraphs and list items (see [parseFaqText]). */
@Composable
private fun FaqText(text: String, style: androidx.compose.ui.text.TextStyle, color: androidx.compose.ui.graphics.Color) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        for (block in remember(text) { parseFaqText(text) }) {
            when (block) {
                is FaqBlock.Paragraph -> Text(block.text, style = style, color = color, modifier = Modifier.padding(top = 4.dp))
                is FaqBlock.Bullet -> Row {
                    Text("•", style = style, color = color, modifier = Modifier.padding(start = 4.dp, end = 8.dp))
                    Text(block.text, style = style, color = color, modifier = Modifier.weight(1f))
                }
            }
        }
    }
}
