package com.portmaster.local;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.res.Configuration;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.net.IDN;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Supplier;

public final class Dashboard extends Activity {
    private static final int CHOOSE_VPN = 1;
    private static final int CONNECTIONS = 0;
    private static final int FILTERS = 1;
    private static final int BLOCKED = 2;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Button[] tabs = new Button[3];
    private final Button[] directions = new Button[3];
    private final View[] panels = new View[3];
    private final List<JSONObject> sources = new ArrayList<>();
    private final List<JSONObject> connections = new ArrayList<>();
    private final List<JSONObject> visibleConnections = new ArrayList<>();
    private final List<String> blocked = new ArrayList<>();
    private final DateFormat times = DateFormat.getTimeInstance(DateFormat.SHORT);

    private RowsAdapter connectionRows;
    private RowsAdapter filterRows;
    private RowsAdapter blockedRows;
    private Button toggle, update;
    private TextView status, stats, filterStatus;
    private Switch adult;
    private EditText domain;
    private String appliedSources = "", appliedConnections = "", appliedBlocks = "";
    private int tab = CONNECTIONS, direction;
    private int background, surface, ink, subtle, accent, tint;
    private boolean resumed, refreshing, changing, startPending;

    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            renderStatus();
            fetch();
            if (resumed) main.postDelayed(this, 1500);
        }
    };

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        boolean dark = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
            == Configuration.UI_MODE_NIGHT_YES;
        background = dark ? 0xff101b20 : 0xffedf3f3;
        surface = dark ? 0xff18262b : 0xffffffff;
        ink = dark ? 0xffedf7f5 : 0xff152b2e;
        subtle = dark ? 0xffb1c5c4 : 0xff4c6265;
        accent = dark ? 0xff86dfcb : 0xff006450;
        tint = dark ? 0xff24413e : 0xffd9ede7;
        getWindow().setStatusBarColor(background);
        getWindow().setNavigationBarColor(background);
        getWindow().getDecorView().setSystemUiVisibility(dark ? 0
            : View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        if (saved != null) tab = saved.getInt("tab", CONNECTIONS);

        LinearLayout root = column();
        root.setBackgroundColor(background);
        root.setOnApplyWindowInsetsListener((view, insets) -> {
            applyInsets(view, insets);
            return insets;
        });
        root.addView(header());
        root.addView(tabBar());
        FrameLayout content = new FrameLayout(this);
        panels[CONNECTIONS] = connectionPanel();
        panels[FILTERS] = filterPanel();
        panels[BLOCKED] = blockPanel();
        for (View panel : panels) {
            content.addView(panel, new FrameLayout.LayoutParams(-1, -1));
        }
        root.addView(content, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(root);
        showTab(tab);
        renderStatus();
    }

    private void applyInsets(View view, WindowInsets insets) {
        // Android 15 lets the window extend behind the status and navigation bars.
        if (Build.VERSION.SDK_INT >= 35) {
            android.graphics.Insets bars = insets.getInsets(
                WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            int bottom = Math.max(bars.bottom, insets.getInsets(WindowInsets.Type.ime()).bottom);
            view.setPadding(bars.left, bars.top, bars.right, bottom);
        }
    }

    private LinearLayout header() {
        LinearLayout header = column();
        header.setPadding(dp(16), dp(12), dp(16), dp(6));
        TextView title = text("Portmaster-Local", 24, ink, true);
        if (Build.VERSION.SDK_INT >= 28) title.setAccessibilityHeading(true);
        header.addView(title);
        LinearLayout card = column();
        card.setPadding(dp(14), dp(11), dp(14), dp(8));
        card.setBackground(panelBackground(surface));
        LinearLayout.LayoutParams cardParams = new LinearLayout.LayoutParams(-1, -2);
        cardParams.topMargin = dp(8);
        header.addView(card, cardParams);
        status = text("", 15, accent, true);
        stats = text("Loading filters…", 13, subtle, false);
        stats.setPadding(0, dp(4), 0, dp(4));
        toggle = button("Start protection");
        toggle.setOnClickListener(v -> changeVpn());
        card.addView(status);
        card.addView(stats);
        card.addView(toggle, new LinearLayout.LayoutParams(-1, -2));
        TextView vpnNote = text("Android has one VPN slot. Pause Karma Firewall before starting Portmaster.", 12, subtle, false);
        vpnNote.setPadding(0, dp(5), 0, 0);
        card.addView(vpnNote);
        return header;
    }

    private LinearLayout tabBar() {
        LinearLayout bar = row();
        bar.setPadding(dp(11), 0, dp(11), 0);
        String[] titles = {"Connections", "Filters", "Blocked sites"};
        for (int i = 0; i < titles.length; i++) {
            final int index = i;
            tabs[i] = button(titles[i]);
            tabs[i].setOnClickListener(v -> showTab(index));
            bar.addView(tabs[i], new LinearLayout.LayoutParams(0, -2, 1));
        }
        return bar;
    }

    private View connectionPanel() {
        LinearLayout panel = panel();
        LinearLayout bar = row();
        String[] labels = {"All traffic", "Outgoing", "Incoming"};
        for (int i = 0; i < labels.length; i++) {
            final int index = i;
            directions[i] = button(labels[i]);
            directions[i].setTextSize(12);
            directions[i].setOnClickListener(v -> {
                direction = index;
                updateConnectionRows();
            });
            bar.addView(directions[i], new LinearLayout.LayoutParams(0, -2, 1));
        }
        panel.addView(bar);
        TextView explanation = text("Incoming shows replies to connections made by this phone.", 12, subtle, false);
        explanation.setPadding(dp(4), 0, dp(4), dp(6));
        panel.addView(explanation);
        TextView noConnections = emptyText("Captured TCP, UDP and DNS activity appears here.");
        connectionRows = new RowsAdapter() {
            @Override public int getCount() { return visibleConnections.size(); }
            @Override public Object getItem(int position) { return visibleConnections.get(position); }
            @Override public long getItemId(int position) { return visibleConnections.get(position).optLong("id"); }
            @Override public boolean hasStableIds() { return true; }
            @Override public View getView(int position, View reusable, ViewGroup parent) {
                DetailRow view = reusable instanceof DetailRow ? (DetailRow) reusable : new DetailRow();
                JSONObject item = visibleConnections.get(position);
                String host = item.optString("domain", "");
                String destination = item.optString("remote");
                boolean named = !host.isEmpty() && !"null".equals(host);
                String time = times.format(new Date(item.optLong("started")));
                view.title.setText(named ? host : destination);
                view.detail.setText(item.optString("protocol") + " · " + item.optString("state") + " · " + time
                    + (named ? "\n" + destination : ""));
                view.footer.setText("↑ " + bytes(item.optLong("out_bytes"))
                    + "    ↓ " + bytes(item.optLong("in_bytes")));
                return view;
            }
        };
        ListView list = list(panel, connectionRows, noConnections);
        list.setOnItemClickListener((p, view, position, id) -> inspectConnection(visibleConnections.get(position)));
        updateConnectionRows();
        return panel;
    }

    private View filterPanel() {
        LinearLayout panel = panel();
        LinearLayout controls = row();
        adult = new Switch(this);
        adult.setText("NSFW filter");
        adult.setTextColor(ink);
        adult.setMinHeight(dp(48));
        adult.setSwitchPadding(dp(10));
        controls.addView(adult, new LinearLayout.LayoutParams(0, -2, 1));
        update = button("Update lists");
        update.setOnClickListener(v -> change(() -> Mobile.requestUpdate(), "Update requested"));
        controls.addView(update);
        panel.addView(controls);
        filterStatus = text("Enabled lists download automatically.", 12, subtle, false);
        filterStatus.setPadding(dp(4), 0, dp(4), dp(7));
        panel.addView(filterStatus);
        filterRows = new RowsAdapter() {
            @Override public int getCount() { return sources.size(); }
            @Override public Object getItem(int position) { return sources.get(position); }
            @Override public long getItemId(int position) { return sources.get(position).optString("id").hashCode(); }
            @Override public boolean hasStableIds() { return true; }
            @Override public View getView(int position, View reusable, ViewGroup parent) {
                FilterRow view = reusable instanceof FilterRow ? (FilterRow) reusable : new FilterRow();
                JSONObject source = sources.get(position);
                String label = source.optString("name");
                String id = source.optString("id");
                boolean enabled = source.optBoolean("enabled");
                int count = source.optInt("count");
                String state = !enabled ? "Off" : count > 0 ? number(count) + " entries loaded" : "Enabled · download pending";
                String error = source.optString("error", "");
                if (enabled && !error.isEmpty() && !"null".equals(error)) {
                    state += " · update failed";
                }
                view.title.setText(label);
                view.detail.setText(source.optString("category") + " · " + state);
                view.selection.setOnCheckedChangeListener(null);
                view.selection.setChecked(enabled);
                view.selection.setContentDescription(label);
                view.selection.setOnCheckedChangeListener((button, checked) -> {
                    if (changing) {
                        view.selection.setOnCheckedChangeListener(null);
                        view.selection.setChecked(enabled);
                        appliedSources = "";
                        fetch();
                    } else {
                        change(() -> Mobile.setFilter(id, false, checked), null);
                    }
                });
                return view;
            }
        };
        list(panel, filterRows, emptyText("Loading filter lists…"));
        return panel;
    }

    private View blockPanel() {
        LinearLayout panel = panel();
        LinearLayout controls = row();
        domain = new EditText(this);
        domain.setSingleLine();
        domain.setTextColor(ink);
        domain.setHintTextColor(subtle);
        domain.setHint("example.org");
        domain.setContentDescription("Domain or website address");
        domain.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        domain.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_DONE);
        controls.addView(domain, new LinearLayout.LayoutParams(0, -2, 1));
        Button add = button("Block site");
        add.setOnClickListener(v -> blockInput());
        controls.addView(add);
        panel.addView(controls);
        domain.setOnEditorActionListener((view, action, event) -> {
            if (action != android.view.inputmethod.EditorInfo.IME_ACTION_DONE) return false;
            blockInput();
            return true;
        });
        TextView noBlocks = emptyText("Add a domain to block it and all its subdomains.");
        blockedRows = new RowsAdapter() {
            @Override public int getCount() { return blocked.size(); }
            @Override public Object getItem(int position) { return blocked.get(position); }
            @Override public View getView(int position, View reusable, ViewGroup parent) {
                LinearLayout line = reusable instanceof LinearLayout ? (LinearLayout) reusable : row();
                if (line.getChildCount() == 0) {
                    line.setPadding(dp(12), dp(4), dp(5), dp(4));
                    line.setBackground(panelBackground(surface));
                    line.addView(text("", 15, ink, true), new LinearLayout.LayoutParams(0, -2, 1));
                    line.addView(button("Remove"));
                }
                String name = blocked.get(position);
                ((TextView) line.getChildAt(0)).setText(name);
                Button remove = (Button) line.getChildAt(1);
                remove.setContentDescription("Remove block for " + name);
                remove.setOnClickListener(v -> change(() -> Mobile.setDomainBlocked(name, false), "Block removed"));
                return line;
            }
        };
        list(panel, blockedRows, noBlocks);
        return panel;
    }

    private void inspectConnection(JSONObject item) {
        String host = item.optString("domain", "");
        boolean named = !host.isEmpty() && !"null".equals(host);
        AlertDialog.Builder dialog = new AlertDialog.Builder(this)
            .setTitle(named ? host : item.optString("remote"))
            .setMessage(item.optString("protocol") + " · " + item.optString("state")
                + "\nLocal " + item.optString("local") + "\nRemote " + item.optString("remote")
                + "\nOutgoing " + bytes(item.optLong("out_bytes")) + " · Incoming " + bytes(item.optLong("in_bytes")))
            .setNegativeButton("Close", null);
        if (named && !blocked.contains(host)) {
            dialog.setPositiveButton("Block domain", (d, which) ->
                change(() -> Mobile.setDomainBlocked(host, true), "Blocked " + host));
        }
        dialog.show();
    }

    private void blockInput() {
        if (changing) return;
        try {
            String host = hostOnly(domain.getText().toString());
            change(() -> Mobile.setDomainBlocked(host, true), "Blocked " + host, () -> {
                domain.setText("");
                domain.clearFocus();
                getSystemService(android.view.inputmethod.InputMethodManager.class)
                    .hideSoftInputFromWindow(domain.getWindowToken(), 0);
            });
        } catch (IllegalArgumentException err) {
            domain.setError("Enter a domain or an HTTP(S) website address");
        }
    }

    static String hostOnly(String input) {
        String value = input.trim().replaceFirst("^\\*\\.", "");
        if (!value.matches("(?i)^https?://.*")) value = "https://" + value;
        android.net.Uri uri = android.net.Uri.parse(value);
        String host = uri.getHost();
        if (host == null || uri.getUserInfo() != null) throw new IllegalArgumentException("Invalid host");
        String ascii = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        ascii = ascii.replaceFirst("\\.$", "");
        if (!ascii.contains(".") || ascii.matches("[0-9.]+")) throw new IllegalArgumentException("Invalid domain");
        return ascii;
    }

    private void changeVpn() {
        if (DnsVpn.running) {
            startService(new Intent(this, DnsVpn.class).setAction(DnsVpn.STOP));
        } else if (!startPending) {
            Intent consent = VpnService.prepare(this);
            if (consent != null) startActivityForResult(consent, CHOOSE_VPN);
            else startFilter();
        }
    }

    private void startFilter() {
        startPending = true;
        renderStatus();
        startForegroundService(new Intent(this, DnsVpn.class));
        main.postDelayed(() -> {
            startPending = false;
            renderStatus();
        }, 2500);
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == CHOOSE_VPN && result == RESULT_OK) startFilter();
    }

    private void renderStatus() {
        if (isDestroyed() || status == null) return;
        String text = startPending && !DnsVpn.running ? "Starting protection…" : DnsVpn.status;
        status.setText(text);
        status.setTextColor(DnsVpn.active ? accent : ink);
        toggle.setText(DnsVpn.running ? "Stop protection" : "Start protection");
        toggle.setEnabled(!startPending || DnsVpn.running);
    }

    private void fetch() {
        if (!resumed || refreshing || isDestroyed()) return;
        refreshing = true;
        boolean needConnections = tab == CONNECTIONS;
        worker.execute(() -> {
            String error = Mobile.init(getFilesDir().getAbsolutePath());
            String state = error == null ? Mobile.state() : "{}";
            String traffic = error == null && needConnections ? Mobile.connections() : null;
            main.post(() -> {
                refreshing = false;
                if (!resumed || isDestroyed()) return;
                if (error != null) {
                    stats.setText(error);
                    return;
                }
                try {
                    renderData(new JSONObject(state), traffic);
                } catch (JSONException err) {
                    stats.setText("Could not read filter status");
                }
            });
        });
    }

    private void renderData(JSONObject state, String data) throws JSONException {
        JSONArray catalog = state.optJSONArray("sources");
        if (catalog == null) return;
        int enabled = 0, loaded = 0, adultEnabled = 0, adultLoaded = 0;
        for (int i = 0; i < catalog.length(); i++) {
            JSONObject source = catalog.getJSONObject(i);
            if (!source.optBoolean("enabled")) continue;
            boolean ready = source.optInt("count") > 0;
            boolean nsfw = "NSFW".equals(source.optString("category"));
            enabled++;
            if (nsfw) adultEnabled++;
            if (ready) {
                loaded++;
                if (nsfw) adultLoaded++;
            }
        }
        String adultState = adultLoaded > 0 ? "NSFW ready" : adultEnabled > 0 ? "NSFW pending" : "NSFW off";
        stats.setText(adultState + " · " + loaded + "/" + enabled + " lists loaded · "
            + number(state.optLong("blocked")) + " blocked");
        String filterState = state.optBoolean("updating")
            ? "Updating " + state.optString("update_current")
            : number(state.optLong("domains")) + " loaded domains. Enabled lists update automatically.";
        filterStatus.setText(filterState);
        update.setEnabled(!changing);
        adult.setEnabled(!changing);
        adult.setOnCheckedChangeListener(null);
        adult.setChecked(adultEnabled > 0);
        adult.setOnCheckedChangeListener((control, checked) -> change(
            () -> Mobile.setFilter("NSFW", true, checked), null));

        String sourceVersion = catalog.toString();
        if (!sourceVersion.equals(appliedSources)) {
            appliedSources = sourceVersion;
            sources.clear();
            for (int i = 0; i < catalog.length(); i++) sources.add(catalog.getJSONObject(i));
            // Keep adult filters at the top and avoid moving switches within a category.
            sources.sort((a, b) -> Boolean.compare(!"NSFW".equals(a.optString("category")), !"NSFW".equals(b.optString("category"))));
            filterRows.notifyDataSetChanged();
        }
        JSONArray rules = state.optJSONArray("custom_blocks");
        String ruleVersion = rules == null ? "[]" : rules.toString();
        if (!ruleVersion.equals(appliedBlocks)) {
            appliedBlocks = ruleVersion;
            blocked.clear();
            if (rules != null) for (int i = 0; i < rules.length(); i++) blocked.add(rules.getString(i));
            blockedRows.notifyDataSetChanged();
        }
        if (data != null && !data.equals(appliedConnections)) {
            appliedConnections = data;
            connections.clear();
            JSONArray rows = new JSONArray(data);
            for (int i = 0; i < rows.length(); i++) connections.add(rows.getJSONObject(i));
            updateConnectionRows();
        }
    }

    private void updateConnectionRows() {
        for (int i = 0; i < directions.length; i++) directions[i].setSelected(i == direction);
        visibleConnections.clear();
        for (JSONObject connection : connections) {
            if ((direction == 1 && connection.optLong("out_bytes") == 0)
                || (direction == 2 && connection.optLong("in_bytes") == 0)) continue;
            visibleConnections.add(connection);
        }
        connectionRows.notifyDataSetChanged();
    }

    private void change(Supplier<String> action, String message) { change(action, message, null); }

    private void change(Supplier<String> action, String message, Runnable completed) {
        if (changing) return;
        changing = true;
        worker.execute(() -> {
            String init = Mobile.init(getFilesDir().getAbsolutePath());
            String error = init == null ? action.get() : init;
            main.post(() -> {
                changing = false;
                if (isDestroyed()) return;
                if (error != null) {
                    Toast.makeText(this, error, Toast.LENGTH_LONG).show();
                } else {
                    if (completed != null) completed.run();
                    if (message != null) Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
                }
                appliedSources = "";
                fetch();
            });
        });
    }

    private void showTab(int selected) {
        tab = selected;
        for (int i = 0; i < tabs.length; i++) {
            tabs[i].setSelected(i == tab);
            panels[i].setVisibility(i == tab ? View.VISIBLE : View.GONE);
        }
        fetch();
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private LinearLayout row() {
        LinearLayout layout = new LinearLayout(this);
        layout.setGravity(Gravity.CENTER_VERTICAL);
        return layout;
    }

    private LinearLayout panel() {
        LinearLayout panel = column();
        panel.setPadding(dp(12), dp(4), dp(12), dp(8));
        return panel;
    }

    private TextView emptyText(String value) {
        TextView view = text(value, 14, subtle, false);
        view.setPadding(dp(12), dp(16), dp(12), 0);
        return view;
    }

    private ListView list(LinearLayout panel, RowsAdapter adapter, TextView empty) {
        FrameLayout area = new FrameLayout(this);
        ListView list = new ListView(this);
        list.setDivider(new android.graphics.drawable.ColorDrawable(background));
        list.setDividerHeight(dp(4));
        list.setAdapter(adapter);
        area.addView(list, new FrameLayout.LayoutParams(-1, -1));
        area.addView(empty, new FrameLayout.LayoutParams(-1, -2));
        list.setEmptyView(empty);
        panel.addView(area, new LinearLayout.LayoutParams(-1, 0, 1));
        return list;
    }

    private TextView text(String value, int size, int color, boolean strong) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextColor(color);
        view.setTextSize(size);
        if (strong) view.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return view;
    }

    private Button button(String label) {
        Button button = new Button(this);
        button.setText(label);
        button.setAllCaps(false);
        button.setTextColor(accent);
        button.setMinHeight(dp(48));
        button.setPadding(dp(6), 0, dp(6), 0);
        button.setBackgroundTintList(new ColorStateList(
            new int[][]{new int[]{android.R.attr.state_selected}, new int[]{}}, new int[]{tint, surface}));
        return button;
    }

    private GradientDrawable panelBackground(int color) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(10));
        return shape;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private static String number(long value) { return String.format("%,d", value); }

    private static String bytes(long value) {
        if (value < 1024) return value + " B";
        if (value < 1024 * 1024) return String.format("%.1f KiB", value / 1024.0);
        return String.format("%.1f MiB", value / (1024.0 * 1024));
    }

    private abstract static class RowsAdapter extends BaseAdapter {
        @Override public long getItemId(int position) { return position; }
    }

    private final class DetailRow extends LinearLayout {
        final TextView title = text("", 15, ink, true);
        final TextView detail = text("", 12, subtle, false);
        final TextView footer = text("", 12, accent, false);

        DetailRow() {
            super(Dashboard.this);
            setOrientation(VERTICAL);
            setPadding(dp(12), dp(9), dp(12), dp(8));
            setBackground(panelBackground(surface));
            addView(title);
            addView(detail);
            addView(footer);
        }
    }

    private final class FilterRow extends LinearLayout {
        final TextView title = text("", 15, ink, true);
        final TextView detail = text("", 12, subtle, false);
        final Switch selection = new Switch(Dashboard.this);

        FilterRow() {
            super(Dashboard.this);
            setGravity(Gravity.CENTER_VERTICAL);
            setPadding(dp(12), dp(7), dp(12), dp(7));
            setBackground(panelBackground(surface));
            LinearLayout description = column();
            description.addView(title);
            description.addView(detail);
            addView(description, new LinearLayout.LayoutParams(0, -2, 1));
            selection.setMinWidth(dp(48));
            selection.setMinHeight(dp(48));
            addView(selection);
        }
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putInt("tab", tab);
        super.onSaveInstanceState(state);
    }

    @Override protected void onResume() { super.onResume(); resumed = true; refresh.run(); }
    @Override protected void onPause() { resumed = false; main.removeCallbacks(refresh); super.onPause(); }
    @Override protected void onDestroy() { worker.shutdownNow(); main.removeCallbacksAndMessages(null); super.onDestroy(); }
}
