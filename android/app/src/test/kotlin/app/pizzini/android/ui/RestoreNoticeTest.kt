package app.pizzini.android.ui

import app.pizzini.android.engine.RestoreReportInfo
import app.pizzini.android.engine.restoreReportOf
import app.pizzini.ffi.RestoreReportRecord
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RestoreNoticeTest {
    private fun record(kept: List<Int>, dropped: List<Int>) =
        RestoreReportRecord(kept.map { it.toByte() }.toByteArray(), dropped.map { it.toByte() }.toByteArray())

    @Test
    fun theReportCarriesBothPartsSortedAndOnlyOnce() {
        val report = restoreReportOf(record(listOf(3, 2, 3), listOf(5)))
        assertEquals(RestoreReportInfo(listOf(2, 3), listOf(5)), report)
    }

    @Test
    fun anEmptyReportOrNoReportShowsNothing() {
        assertNull(restoreReportOf(null))
        assertNull(restoreReportOf(record(emptyList(), emptyList())))
        assertFalse(showsRestoreNotice(null, 1))
        assertFalse(showsRestoreNotice(RestoreReportInfo(emptyList(), emptyList()), 1))
    }

    @Test
    fun theNoticeShowsOnTheMainDeviceForAReportWithEitherPart() {
        assertTrue(showsRestoreNotice(RestoreReportInfo(listOf(2), emptyList()), 1))
        assertTrue(showsRestoreNotice(RestoreReportInfo(emptyList(), listOf(4)), 1))
        assertFalse(showsRestoreNotice(RestoreReportInfo(listOf(2), listOf(4)), 2))
    }

    @Test
    fun devicesAreNamedByNumber() {
        assertEquals("Device 2, Device 4", restoreDeviceNames(listOf(2, 4)))
    }

    @Test
    fun dismissingTheNoticeRemovesItAndItStaysGone() {
        val messaging = FakeMessaging()
        messaging.restoreReport.value = RestoreReportInfo(listOf(2), listOf(3))
        assertTrue(showsRestoreNotice(messaging.restoreReport.value, messaging.localDevice))
        messaging.dismissRestoreReport()
        assertNull(messaging.restoreReport.value)
        assertFalse(showsRestoreNotice(messaging.restoreReport.value, messaging.localDevice))
    }
}
