package com.sesame.app.shizuku;

interface IGhostlockStatusCallback {
    void onStatus(String step, String status);
    /* Post-W1 carrier-node request: the native's automatic pair is the
     * preselect hint. The app answers through sendCarrierSelection(). */
    void onCarrierRequest(String autoFirst, String autoSecond);
}
