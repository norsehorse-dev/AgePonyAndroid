package com.agepony.app.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.font.FontWeight

// UI text uses the platform sans through Material's type scale. Rows are
// bodyLarge (16sp regular), section headings titleMedium (semibold), secondary
// lines bodyMedium, captions bodySmall. Screen titles live in the TopAppBar.
private val Base = Typography()

val AgeTypography = Base.copy(
    titleMedium = Base.titleMedium.copy(fontWeight = FontWeight.SemiBold),
)

/**
 * Monospace for real data only: age recipients and identities, SSH lines,
 * fingerprints, transfer codes. Never for labels, buttons or headings.
 */
val Typography.mono: TextStyle
    // Left to right whatever the app's language (5.3.0, right-to-left layout): a key, a
    // fingerprint, a file name or a command must never reorder inside Persian or Arabic text.
    get() = bodyMedium.copy(fontFamily = FontFamily.Monospace, textDirection = TextDirection.Ltr)

/** A short code the user compares between two screens (transfer and confirmation codes). */
val Typography.code: TextStyle
    get() = headlineSmall.copy(fontFamily = FontFamily.Monospace, textDirection = TextDirection.Ltr)
