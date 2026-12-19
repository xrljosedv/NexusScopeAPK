package com.nexusscope.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object NexusColors {
    val BgPrimary = Color(0xFF070C17)
    val BgSurface = Color(0xFF0E1629)
    val BgCard = Color(0xFF131E36)
    val BgElevated = Color(0xFF1A2845)
    val BorderSubtle = Color(0xFF26385C)
    val CyanAccent = Color(0xFF38BDF8)
    val EmeraldOk = Color(0xFF34D399)
    val AmberWarn = Color(0xFFFBBF24)
    val CrimsonErr = Color(0xFFFB7185)
    val VioletInfo = Color(0xFFA78BFA)
    val TextPrimary = Color(0xFFF1F5F9)
    val TextSecondary = Color(0xFF94A3B8)
}

private val NexusDarkColorScheme = darkColorScheme(
    primary = NexusColors.CyanAccent,
    onPrimary = Color(0xFF041421),
    secondary = NexusColors.EmeraldOk,
    onSecondary = Color(0xFF031F15),
    tertiary = NexusColors.VioletInfo,
    background = NexusColors.BgPrimary,
    onBackground = NexusColors.TextPrimary,
    surface = NexusColors.BgSurface,
    onSurface = NexusColors.TextPrimary,
    surfaceVariant = NexusColors.BgCard,
    onSurfaceVariant = NexusColors.TextSecondary,
    outline = NexusColors.BorderSubtle,
    error = NexusColors.CrimsonErr,
    onError = Color(0xFF26030A)
)

@Composable
fun NexusScopeTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = NexusDarkColorScheme,
        content = content
    )
}
