package com.xrljosedv.nexusscope.ui

import android.animation.ObjectAnimator
import android.animation.PropertyValuesHolder
import android.animation.ValueAnimator
import android.view.MotionEvent
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.view.animation.OvershootInterpolator

object UiEffects {

    fun attachSpringClick(view: View) {
        view.setOnTouchListener { v, event ->
            when (event.action) {
                MotionEvent.ACTION_DOWN -> {
                    v.animate().scaleX(0.94f).scaleY(0.94f).alpha(0.88f).setDuration(90).start()
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    v.animate().scaleX(1f).scaleY(1f).alpha(1f).setDuration(180).setInterpolator(OvershootInterpolator(1.8f)).start()
                }
            }
            false
        }
    }

    fun startPulseGlow(view: View): ObjectAnimator {
        val sx = PropertyValuesHolder.ofFloat(View.SCALE_X, 0.92f, 1.18f)
        val sy = PropertyValuesHolder.ofFloat(View.SCALE_Y, 0.92f, 1.18f)
        val al = PropertyValuesHolder.ofFloat(View.ALPHA, 0.45f, 0.95f)
        return ObjectAnimator.ofPropertyValuesHolder(view, sx, sy, al).apply {
            duration = 1400L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            start()
        }
    }

    fun animatePanelReveal(view: View) {
        view.translationY = 130f
        view.alpha = 0f
        view.animate().translationY(0f).alpha(1f).setDuration(230L).setInterpolator(DecelerateInterpolator(1.8f)).start()
    }

    fun animateRowAppear(view: View) {
        view.alpha = 0.3f
        view.translationY = 14f
        view.animate().alpha(1f).translationY(0f).setDuration(160L).setInterpolator(DecelerateInterpolator()).start()
    }
}
