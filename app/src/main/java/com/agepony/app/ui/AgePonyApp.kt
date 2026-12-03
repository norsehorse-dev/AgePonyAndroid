package com.agepony.app.ui

import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.isSpecified
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.agepony.app.review.ReviewPrompt
import com.agepony.app.ui.files.FilesScreen
import com.agepony.app.ui.identities.IdentitiesScreen
import com.agepony.app.ui.notes.NotesScreen
import com.agepony.app.ui.onboarding.OnboardingScreen
import com.agepony.app.ui.text.TextScreen
import com.agepony.app.ui.settings.SettingsScreen
import com.agepony.app.vault.Vault
import com.agepony.app.vault.VaultViewModel

// Fresh launches required before the in-app review nudge may fire (Phase 2f).
private const val REVIEW_PROMPT_MIN_LAUNCHES = 3

/**
 * Root composable: a Scaffold with a bottom NavigationBar over the five tabs.
 * Each tab draws its own TopAppBar, so this Scaffold leaves the top inset to
 * them (contentWindowInsets is empty) and only pads for the bottom bar.
 * Selected tab survives configuration changes via rememberSaveable (AgeTab is
 * an enum, so the default Bundle-backed saver handles it).
 */
@Composable
fun AgePonyApp(vm: VaultViewModel) {
    val vault: Vault = vm.vault
    // Seed from the persisted tab so returning from background (which re-locks
    // the vault and disposes this composable) restores the same tab rather than
    // resetting to Files. rememberSaveable additionally covers config changes.
    var selectedTab by rememberSaveable {
        mutableStateOf(
            vault.lastTab?.let { name -> AgeTab.entries.firstOrNull { it.name == name } }
                ?: AgeTab.FILES
        )
    }
    // Persist every change so the choice survives re-lock and process death.
    LaunchedEffect(selectedTab) { vault.lastTab = selectedTab.name }

    // First-run walkthrough (Phase 2e). Shown once after the vault is created,
    // tracked by the previously-unused Vault.hasCompletedOnboarding pref, and
    // re-openable from Settings. Replaying only flips this transient state, not
    // the pref, so it won't re-trigger on the next cold launch.
    var showOnboarding by rememberSaveable { mutableStateOf(!vault.hasCompletedOnboarding) }
    if (showOnboarding) {
        OnboardingScreen(
            vault = vault,
            onFinish = {
                vault.hasCompletedOnboarding = true
                showOnboarding = false
            }
        )
        return
    }

    // In-app review nudge (Phase 2f): fire Play's review flow at most once, after
    // the user has come back a few times, and only past onboarding. Best-effort;
    // Play may show nothing. The explicit Settings "Rate AgePony" button is the
    // reliable path; this is the contextual "nudge" the testers asked for.
    val activity = LocalContext.current as FragmentActivity
    LaunchedEffect(Unit) {
        if (!vault.reviewPromptShown && vault.launchCount >= REVIEW_PROMPT_MIN_LAUNCHES) {
            vault.reviewPromptShown = true
            ReviewPrompt.request(activity)
        }
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        bottomBar = {
            NavigationBar {
                AgeTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = selectedTab == tab,
                        onClick = { selectedTab = tab },
                        icon = { Icon(tab.icon, contentDescription = null) },
                        label = { TabLabel(stringResource(tab.labelRes)) },
                    )
                }
            }
        },
    ) { innerPadding ->
        // consumeWindowInsets so the tab's own TopAppBar, imePadding and Scaffold
        // insets know the bottom bar already covers the navigation bar.
        val tabModifier = Modifier
            .fillMaxSize()
            .padding(innerPadding)
            .consumeWindowInsets(innerPadding)
        when (selectedTab) {
            AgeTab.IDENTITIES -> IdentitiesScreen(
                vault = vault,
                modifier = tabModifier,
            )

            AgeTab.FILES -> FilesScreen(
                vault = vault,
                modifier = tabModifier,
            )

            AgeTab.NOTES -> NotesScreen(
                vault = vault,
                modifier = tabModifier,
            )

            AgeTab.TEXT -> TextScreen(
                vault = vault,
                modifier = tabModifier,
            )

            AgeTab.SETTINGS -> SettingsScreen(
                vm = vm,
                onReplayOnboarding = { showOnboarding = true },
                modifier = tabModifier,
            )
        }
    }
}

/**
 * A tab label on one line. A long word in some languages ("Einstellungen", "Configurações",
 * "Идентичности") is wider than a fifth of a narrow screen and used to break in the middle, so
 * the label steps its size down until it fits, to a floor of 9sp.
 */
@Composable
private fun TabLabel(text: String) {
    val style = LocalTextStyle.current
    val start = if (style.fontSize.isSpecified) style.fontSize.value else 12f
    var size by remember(text, start) { mutableStateOf(start) }
    Text(
        text,
        maxLines = 1,
        softWrap = false,
        style = style.copy(fontSize = size.sp),
        onTextLayout = { layout ->
            if (layout.hasVisualOverflow && size > 9f) size -= 0.5f
        },
    )
}
