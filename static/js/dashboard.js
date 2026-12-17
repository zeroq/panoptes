// Dashboard charts. Data is rendered server-side by json_script; tables in the
// template provide the same values as an accessible non-chart fallback.
(function () {
  "use strict";

  const dataElement = document.getElementById("dashboard-data");
  if (!dataElement || !window.echarts) {
    return;
  }

  let dashboard;
  try {
    dashboard = JSON.parse(dataElement.textContent);
  } catch (error) {
    console.warn("Unable to parse dashboard data", error);
    return;
  }

  const palette = {
    text: "#cbd5e1",
    muted: "#94a3b8",
    grid: "#334155",
    surface: "#0f172a",
    status: {
      published: "#34d399",
      draft: "#818cf8",
      archived: "#94a3b8",
    },
    severity: {
      critical: "#f87171",
      high: "#fb923c",
      medium: "#fbbf24",
      low: "#38bdf8",
      info: "#94a3b8",
    },
    platform: {
      crowdstrike: "#fb7185",
      wiz: "#22d3ee",
      wiz_defend: "#2dd4bf",
      google_secops: "#60a5fa",
    },
  };

  const charts = [];

  function readJson(id) {
    const element = document.getElementById(id);
    return element ? JSON.parse(element.textContent) : null;
  }

  function baseOption(titleText) {
    return {
      backgroundColor: "transparent",
      title: { show: false, text: titleText },
      textStyle: { color: palette.text },
      tooltip: {
        trigger: "axis",
        backgroundColor: palette.surface,
        borderColor: palette.grid,
        textStyle: { color: palette.text },
      },
      legend: {
        textStyle: { color: palette.text },
        pageTextStyle: { color: palette.text },
      },
      grid: { left: "3%", right: "4%", bottom: "3%", top: 48, containLabel: true },
      aria: { enabled: true },
    };
  }

  function mount(elementId, option, onClick) {
    const element = document.getElementById(elementId);
    if (!element) {
      return;
    }
    const chart = window.echarts.init(element, "dark", { renderer: "canvas" });
    chart.setOption(option);
    if (onClick) {
      chart.on("click", onClick);
    }
    charts.push(chart);
  }

  function openUrl(params) {
    if (params && params.data && params.data.url) {
      window.location.assign(params.data.url);
    }
  }

  // 1. Rules by platform, stacked by status.
  const platformData = readJson("dashboard-data");
  if (platformData && Array.isArray(platformData.platforms)) {
    const platforms = platformData.platforms;
    const statusLabels = {
      published: "Published",
      draft: "Draft",
      archived: "Archived",
    };
    const statusOrder = ["published", "draft", "archived"];
    const option = baseOption("Rules by platform and status");
    option.legend.data = statusOrder.map((status) => statusLabels[status]);
    option.xAxis = {
      type: "category",
      data: platforms.map((row) => row.platform_name),
      axisLabel: { color: palette.muted },
      axisLine: { lineStyle: { color: palette.grid } },
    };
    option.yAxis = {
      type: "value",
      minInterval: 1,
      axisLabel: { color: palette.muted },
      splitLine: { lineStyle: { color: palette.grid } },
    };
    option.series = statusOrder.map((status) => ({
      name: statusLabels[status],
      type: "bar",
      stack: "status",
      emphasis: { focus: "series" },
      itemStyle: { color: palette.status[status] },
      label: { show: true, color: "#0f172a", formatter: "{c}" },
      data: platforms.map((row) => ({
        value: row[status],
        url: row.urls ? row.urls[status] : row.url,
      })),
    }));
    mount("chart-platform-status", option, openUrl);
  }

  // 2. Severity distribution per platform.
  if (platformData && Array.isArray(platformData.severity_rows)) {
    const severityOrder = ["critical", "high", "medium", "low", "info"];
    const severityLabels = {
      critical: "Critical",
      high: "High",
      medium: "Medium",
      low: "Low",
      info: "Info",
    };
    const platforms = platformData.platforms || [];
    const lookup = {};
    platformData.severity_rows.forEach((row) => {
      lookup[`${row.platform}:${row.severity}`] = row;
    });
    const option = baseOption("Severity distribution per platform");
    option.legend.data = severityOrder.map((severity) => severityLabels[severity]);
    option.xAxis = {
      type: "category",
      data: platforms.map((row) => row.platform_name),
      axisLabel: { color: palette.muted },
      axisLine: { lineStyle: { color: palette.grid } },
    };
    option.yAxis = {
      type: "value",
      minInterval: 1,
      axisLabel: { color: palette.muted },
      splitLine: { lineStyle: { color: palette.grid } },
    };
    option.series = severityOrder.map((severity) => ({
      name: severityLabels[severity],
      type: "bar",
      stack: "severity",
      emphasis: { focus: "series" },
      itemStyle: { color: palette.severity[severity] },
      label: { show: true, color: "#0f172a", formatter: "{c}" },
      data: platforms.map((platform) => {
        const row = lookup[`${platform.platform}:${severity}`];
        return {
          value: row ? row.count : 0,
          url: row ? row.url : platform.url,
        };
      }),
    }));
    mount("chart-severity", option, openUrl);
  }

  // 3. Top tags horizontal bar.
  if (platformData && Array.isArray(platformData.top_tags)) {
    const tags = platformData.top_tags.slice().reverse();
    const option = baseOption("Top tags");
    option.grid = { left: "3%", right: "8%", bottom: "3%", top: 24, containLabel: true };
    option.tooltip = {
      trigger: "item",
      backgroundColor: palette.surface,
      borderColor: palette.grid,
      textStyle: { color: palette.text },
    };
    option.xAxis = {
      type: "value",
      minInterval: 1,
      axisLabel: { color: palette.muted },
      splitLine: { lineStyle: { color: palette.grid } },
    };
    option.yAxis = {
      type: "category",
      data: tags.map((tag) => tag.name),
      axisLabel: { color: palette.muted },
      axisLine: { lineStyle: { color: palette.grid } },
    };
    option.series = [
      {
        name: "Active rules",
        type: "bar",
        itemStyle: { color: "#818cf8" },
        label: { show: true, position: "right", color: palette.text },
        data: tags.map((tag) => ({ value: tag.count, url: tag.url })),
      },
    ];
    mount("chart-top-tags", option, openUrl);
  }

  // 4. Publishing activity over the last 12 weeks, stacked by platform.
  if (platformData && platformData.publishing) {
    const publishing = platformData.publishing;
    const option = baseOption("Publishing activity");
    option.legend.data = publishing.platforms.map((platform) => platform.label);
    option.xAxis = {
      type: "category",
      data: publishing.weeks.map((week) => week.label),
      axisLabel: { color: palette.muted },
      axisLine: { lineStyle: { color: palette.grid } },
    };
    option.yAxis = {
      type: "value",
      minInterval: 1,
      axisLabel: { color: palette.muted },
      splitLine: { lineStyle: { color: palette.grid } },
    };
    option.series = publishing.platforms.map((platform) => ({
      name: platform.label,
      type: "bar",
      stack: "publishing",
      emphasis: { focus: "series" },
      itemStyle: { color: palette.platform[platform.key] || "#818cf8" },
      label: { show: true, color: "#0f172a", formatter: "{c}" },
      data: (publishing.counts[platform.key] || []).map((count) => ({
        value: count,
        url: platform.url,
      })),
    }));
    mount("chart-publishing", option, openUrl);
  }

  if (charts.length) {
    window.addEventListener("resize", () => {
      charts.forEach((chart) => chart.resize());
    });
  }
})();
