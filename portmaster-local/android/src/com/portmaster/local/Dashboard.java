package com.portmaster.local;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.res.Configuration;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.BaseAdapter;
import android.widget.BaseExpandableListAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ExpandableListView;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Supplier;

public final class Dashboard extends Activity {
    private static final int CHOOSE_VPN = 1;
    private static final int CONNECTIONS = 0;
    private static final int FILTERS = 1;
    private static final int BLOCKED = 2;
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();

    private final Handler main = new Handler(Looper.getMainLooper());
    private final Button[] tabs = new Button[3];
    private final Button[] directions = new Button[3];
    private final View[] panels = new View[3];
    private final List<JSONObject> sources = new ArrayList<>();
    private final List<FilterGroup> groups = new ArrayList<>();
    private final List<JSONObject> connections = new ArrayList<>();
    private final List<JSONObject> visibleConnections = new ArrayList<>();
    private final List<String> blocked = new ArrayList<>();
    private final DateFormat times = DateFormat.getTimeInstance(DateFormat.SHORT);

    private RowsAdapter connectionRows;
    private FilterGroupsAdapter filterRows;
    private RowsAdapter blockedRows;
    private Button toggle, closeDashboard, update;
    private TextView status, stats, filterStatus;
    private ExpandableListView filterList;
    private EditText domain;
    private String appliedSources = "", appliedConnections = "", appliedBlocks = "";
    private int tab = CONNECTIONS, direction;
    private int filterEdits, filterRevision;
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
        closeDashboard = button("Close dashboard");
        closeDashboard.setContentDescription("Close dashboard and keep the VPN running");
        closeDashboard.setOnClickListener(v -> finishAndRemoveTask());
        LinearLayout controls = row();
        controls.addView(toggle, new LinearLayout.LayoutParams(0, -2, 1));
        controls.addView(closeDashboard, new LinearLayout.LayoutParams(0, -2, 1));
        card.addView(status);
        card.addView(stats);
        card.addView(controls);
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
        TextView heading = text("Filter groups", 16, ink, true);
        heading.setPadding(dp(4), 0, 0, 0);
        controls.addView(heading, new LinearLayout.LayoutParams(0, -2, 1));
        update = button("Update lists");
        update.setOnClickListener(v -> change(() -> Mobile.requestUpdate(), "Update requested"));
        controls.addView(update);
        panel.addView(controls);
        filterStatus = text("Enabled lists download automatically.", 12, subtle, false);
        filterStatus.setPadding(dp(4), 0, dp(4), dp(7));
        panel.addView(filterStatus);
        filterList = new ExpandableListView(this);
        filterList.setGroupIndicator(null);
        filterList.setChildDivider(new android.graphics.drawable.ColorDrawable(background));
        filterRows = new FilterGroupsAdapter();
        filterList.setAdapter(filterRows);
        placeList(panel, filterList, emptyText("Loading filter lists…"));
        return panel;
    }

    private void editFilter(String key, boolean category, boolean enabled) {
        String field = category ? "category" : "id";
        for (JSONObject source : sources) {
            if (key.equals(source.optString(field))) {
                try {
                    source.put("enabled", enabled);
                } catch (JSONException error) {
                    throw new IllegalStateException(error);
                }
            }
        }
        filterRevision++;
        filterEdits++;
        filterStatus.setText("Saving filter changes…");
        filterRows.notifyDataSetChanged();

        // Every tap is queued in order. A polling snapshot taken before the
        // last edit must never replace the switches' pending selections.
        WORKER.execute(() -> {
            String error = Mobile.setFilter(key, category, enabled);
            main.post(() -> {
                filterEdits--;
                if (isDestroyed()) return;
                if (error != null) Toast.makeText(this, error, Toast.LENGTH_LONG).show();
                appliedSources = "";
                fetch();
            });
        });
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
        if (DnsVpn.alwaysOn) {
            startActivity(new Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } else if (DnsVpn.running) {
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
        startForegroundService(new Intent(this, DnsVpn.class).setAction(DnsVpn.START));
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
        toggle.setText(DnsVpn.alwaysOn ? "VPN settings" : DnsVpn.running ? "Stop protection" : "Start protection");
        toggle.setEnabled(!startPending || DnsVpn.running);
        closeDashboard.setVisibility(DnsVpn.running ? View.VISIBLE : View.GONE);
    }

    private void fetch() {
        if (!resumed || refreshing || isDestroyed()) return;
        refreshing = true;
        boolean needConnections = tab == CONNECTIONS;
        int revision = filterRevision;
        WORKER.execute(() -> {
            String error = Mobile.init(getFilesDir().getAbsolutePath());
            boolean canDownload = getSystemService(ConnectivityManager.class).getActiveNetwork() != null;
            String state = error == null ? Mobile.state(canDownload) : "{}";
            String traffic = error == null && needConnections ? Mobile.connections() : null;
            main.post(() -> {
                refreshing = false;
                if (!resumed || isDestroyed()) return;
                if (error != null) {
                    stats.setText(error);
                    return;
                }
                try {
                    renderData(new JSONObject(state), traffic, revision == filterRevision && filterEdits == 0);
                } catch (JSONException err) {
                    stats.setText("Could not read filter status");
                }
            });
        });
    }

    private void renderFilters(JSONObject state) throws JSONException {
        JSONArray catalog = state.optJSONArray("sources");
        if (catalog == null) return;
        int enabled = 0, loaded = 0;
        for (int i = 0; i < catalog.length(); i++) {
            JSONObject source = catalog.getJSONObject(i);
            if (!source.optBoolean("enabled")) continue;
            enabled++;
            if (source.optInt("count") > 0) loaded++;
        }
        stats.setText(loaded + "/" + enabled + " lists loaded · "
            + number(state.optLong("blocked")) + " blocked");
        String filterState = state.optBoolean("updating")
            ? "Updating " + state.optString("update_current")
            : number(state.optLong("domains")) + " loaded domains. Enabled lists update automatically.";
        filterStatus.setText(filterState);
        update.setEnabled(!changing);
        String sourceVersion = catalog.toString();
        if (!sourceVersion.equals(appliedSources)) {
            appliedSources = sourceVersion;
            sources.clear();
            Map<String, FilterGroup> byCategory = new LinkedHashMap<>();
            for (int i = 0; i < catalog.length(); i++) {
                JSONObject item = catalog.getJSONObject(i);
                String category = item.optString("category");
                sources.add(item);
                byCategory.computeIfAbsent(category, FilterGroup::new).lists.add(item);
            }
            groups.clear();
            JSONArray order = state.getJSONArray("filter_category_order");
            for (int i = 0; i < order.length(); i++) {
                FilterGroup group = byCategory.remove(order.getString(i));
                if (group != null) groups.add(group);
            }
            groups.addAll(byCategory.values());
            filterRows.notifyDataSetChanged();
        }
    }

    private void renderData(JSONObject state, String data, boolean currentFilters) throws JSONException {
        if (currentFilters) renderFilters(state);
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
        WORKER.execute(() -> {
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
        ListView list = new ListView(this);
        list.setAdapter(adapter);
        placeList(panel, list, empty);
        return list;
    }

    private void placeList(LinearLayout panel, ListView list, TextView empty) {
        FrameLayout area = new FrameLayout(this);
        list.setDivider(new android.graphics.drawable.ColorDrawable(background));
        list.setDividerHeight(dp(4));
        area.addView(list, new FrameLayout.LayoutParams(-1, -1));
        area.addView(empty, new FrameLayout.LayoutParams(-1, -2));
        list.setEmptyView(empty);
        panel.addView(area, new LinearLayout.LayoutParams(-1, 0, 1));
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

    private static final class FilterGroup {
        final String id;
        final List<JSONObject> lists = new ArrayList<>();

        FilterGroup(String id) { this.id = id; }

        String title() { return id.isEmpty() ? "Other Filters" : id; }
    }

    private final class FilterGroupsAdapter extends BaseExpandableListAdapter {
        @Override public int getGroupCount() { return groups.size(); }
        @Override public FilterGroup getGroup(int group) { return groups.get(group); }
        @Override public long getGroupId(int group) { return getGroup(group).id.hashCode(); }
        @Override public int getChildrenCount(int group) { return getGroup(group).lists.size(); }
        @Override public JSONObject getChild(int group, int child) { return getGroup(group).lists.get(child); }
        @Override public long getChildId(int group, int child) { return getChild(group, child).optString("id").hashCode(); }
        @Override public boolean hasStableIds() { return true; }
        @Override public boolean isChildSelectable(int group, int child) { return false; }

        @Override public View getGroupView(int position, boolean expanded, View reusable, ViewGroup parent) {
            FilterRow view = reusable instanceof FilterRow ? (FilterRow) reusable : new FilterRow();
            FilterGroup group = getGroup(position);
            String name = group.title();
            int enabled = 0, loaded = 0;
            for (JSONObject source : group.lists) {
                if (source.optBoolean("enabled")) {
                    enabled++;
                    if (source.optInt("count") > 0) loaded++;
                }
            }
            view.setPadding(dp(12), dp(7), dp(12), dp(7));
            view.title.setText((expanded ? "▾  " : "▸  ") + name);
            view.detail.setText(enabled + "/" + group.lists.size() + " enabled · " + loaded + " loaded");
            view.description.setContentDescription((expanded ? "Collapse " : "Expand ") + name);
            view.description.setOnClickListener(v -> {
                if (filterList.isGroupExpanded(position)) filterList.collapseGroup(position);
                else filterList.expandGroup(position);
            });
            view.bindSwitch(name + " group", enabled > 0, checked -> editFilter(group.id, true, checked));
            return view;
        }

        @Override public View getChildView(int group, int child, boolean last, View reusable, ViewGroup parent) {
            FilterRow view = reusable instanceof FilterRow ? (FilterRow) reusable : new FilterRow();
            JSONObject source = getChild(group, child);
            String label = source.optString("name");
            boolean enabled = source.optBoolean("enabled");
            int count = source.optInt("count");
            String state = !enabled ? "Off" : count > 0 ? number(count) + " entries loaded" : "Enabled · download pending";
            if (enabled && !source.isNull("error")) state += " · update failed";
            view.setPadding(dp(24), dp(4), dp(12), dp(4));
            view.title.setText(label);
            view.detail.setText(state);
            view.description.setContentDescription(null);
            view.description.setOnClickListener(null);
            view.description.setClickable(false);
            view.bindSwitch(label, enabled, checked -> editFilter(source.optString("id"), false, checked));
            return view;
        }
    }

    private final class FilterRow extends LinearLayout {
        final TextView title = text("", 15, ink, true);
        final TextView detail = text("", 12, subtle, false);
        final LinearLayout description = column();
        final Switch selection = new Switch(Dashboard.this);

        FilterRow() {
            super(Dashboard.this);
            setGravity(Gravity.CENTER_VERTICAL);
            setPadding(dp(12), dp(7), dp(12), dp(7));
            setBackground(panelBackground(surface));
            description.addView(title);
            description.addView(detail);
            addView(description, new LinearLayout.LayoutParams(0, -2, 1));
            selection.setMinWidth(dp(48));
            selection.setMinHeight(dp(48));
            addView(selection);
        }

        void bindSwitch(String label, boolean enabled, java.util.function.Consumer<Boolean> change) {
            selection.setOnCheckedChangeListener(null);
            selection.setChecked(enabled);
            selection.setContentDescription(label);
            selection.setOnCheckedChangeListener((button, checked) -> change.accept(checked));
        }
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putInt("tab", tab);
        super.onSaveInstanceState(state);
    }

    @Override protected void onResume() { super.onResume(); resumed = true; refresh.run(); }
    @Override protected void onUserLeaveHint() {
        super.onUserLeaveHint();
        // Some launchers offer the foreground task for swiping even when
        // excludeFromRecents is set. Removing our own task keeps the VPN alive.
        if (DnsVpn.running && !isInMultiWindowMode()) finishAndRemoveTask();
    }
    @Override protected void onPause() { resumed = false; main.removeCallbacks(refresh); super.onPause(); }
    @Override protected void onDestroy() { main.removeCallbacksAndMessages(null); super.onDestroy(); }
}
