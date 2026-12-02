package app.pizzini.android

import android.app.Application

class PizziniApplication : Application() {
    lateinit var graph: AppGraph
        private set

    override fun onCreate() {
        super.onCreate()
        graph = AppGraph(this)
        graph.ensureLoaded()
    }
}
