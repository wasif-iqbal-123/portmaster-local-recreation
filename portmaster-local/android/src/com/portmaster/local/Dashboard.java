package com.portmaster.local;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

public final class Dashboard extends Activity {
    private final Handler handler = new Handler();
    private TextView status;
    private Button start, stop;
    private final Runnable refresh = new Runnable() {
        public void run() {
            status.setText(DnsVpn.status + "\n" + Mobile.counts());
            start.setEnabled(!DnsVpn.running);
            stop.setEnabled(DnsVpn.running);
            handler.postDelayed(this, 1500);
        }
    };

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = (int)(24 * getResources().getDisplayMetrics().density);
        layout.setPadding(pad, pad * 2, pad, pad);
        TextView info = new TextView(this);
        info.setText("Local DNS filter for ads, malware, and phishing. Filter lists update daily while the service is running.");
        layout.addView(info);
        status = new TextView(this);
        status.setPadding(0, pad, 0, pad);
        layout.addView(status);
        start = new Button(this);
        start.setText("Enable DNS filtering");
        start.setOnClickListener(v -> {
            Intent consent = VpnService.prepare(this);
            if (consent != null) startActivityForResult(consent, 1);
            else startFilter();
        });
        stop = new Button(this);
        stop.setText("Stop and restore network DNS");
        stop.setOnClickListener(v -> startService(new Intent(this, DnsVpn.class).setAction(DnsVpn.STOP)));
        layout.addView(start);
        layout.addView(stop);
        setContentView(layout);
    }
    private void startFilter() { startForegroundService(new Intent(this, DnsVpn.class)); }
    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == 1 && result == RESULT_OK) startFilter();
    }
    @Override protected void onResume() { super.onResume(); refresh.run(); }
    @Override protected void onPause() { handler.removeCallbacks(refresh); super.onPause(); }
}
