package com.xrljosedv.nexusscope.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.util.AttributeSet
import android.view.View
import kotlin.math.sin
import kotlin.random.Random

class SnowfallOverlayView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private data class Flake(
        var x: Float,
        var y: Float,
        val radius: Float,
        val speedY: Float,
        val driftAmp: Float,
        var phase: Float,
        val alpha: Int,
        val isGoldStar: Boolean
    )

    private val snowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        style = Paint.Style.FILL
    }
    private val goldPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#FDE68A")
        style = Paint.Style.FILL
    }

    private val flakes = ArrayList<Flake>(26)
    private var running = false
    private val frameRunnable = object : Runnable {
        override fun run() {
            if (!running || !isAttachedToWindow || visibility != VISIBLE) return
            updateFlakes()
            invalidate()
            postDelayed(this, 42L)
        }
    }

    init {
        isClickable = false
        isFocusable = false
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (w > 0 && h > 0 && flakes.isEmpty()) {
            val density = resources.displayMetrics.density
            repeat(24) { idx ->
                flakes.add(
                    Flake(
                        x = Random.nextFloat() * w,
                        y = Random.nextFloat() * h,
                        radius = (1.4f + Random.nextFloat() * 2.5f) * density,
                        speedY = (0.7f + Random.nextFloat() * 1.4f) * density,
                        driftAmp = (0.35f + Random.nextFloat() * 0.7f) * density,
                        phase = Random.nextFloat() * 6.28f,
                        alpha = 70 + Random.nextInt(125),
                        isGoldStar = idx % 6 == 0
                    )
                )
            }
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        startAnim()
    }

    override fun onDetachedFromWindow() {
        stopAnim()
        super.onDetachedFromWindow()
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        if (visibility == VISIBLE) startAnim() else stopAnim()
    }

    private fun startAnim() {
        if (running) return
        running = true
        removeCallbacks(frameRunnable)
        postDelayed(frameRunnable, 42L)
    }

    private fun stopAnim() {
        running = false
        removeCallbacks(frameRunnable)
    }

    private fun updateFlakes() {
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        for (f in flakes) {
            f.phase += 0.06f
            f.y += f.speedY
            f.x += sin(f.phase.toDouble()).toFloat() * f.driftAmp
            if (f.y > h + 12f) {
                f.y = -10f
                f.x = Random.nextFloat() * w
            }
            if (f.x < -10f) f.x = w + 8f
            if (f.x > w + 10f) f.x = -8f
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        for (f in flakes) {
            val p = if (f.isGoldStar) goldPaint else snowPaint
            p.alpha = f.alpha
            canvas.drawCircle(f.x, f.y, f.radius, p)
        }
    }
}
