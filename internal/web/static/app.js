// app.js — progressive enhancement for Passage pages, kept external so the
// strict CSP (script-src 'self') allows it. Templates mark interactive
// elements with data- attributes; this file wires them via delegation.
(function () {
  "use strict";

  // [data-copy="<selector>"]: copy the target element's text to the clipboard.
  var copyFallback = function (text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.className = "sr-only";
    document.body.appendChild(ta);
    var ok = false;
    try {
      ta.focus({ preventScroll: true });
      ta.select();
      ok = document.execCommand("copy");
    } catch (err) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  };

  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-copy]");
    if (!btn) return;
    var target = document.querySelector(btn.getAttribute("data-copy"));
    if (!target) return;
    var text;
    if (target.tagName === "UL" || target.tagName === "OL") {
      text = Array.prototype.map
        .call(target.querySelectorAll("li"), function (li) {
          return li.textContent.trim();
        })
        .join("\n");
    } else {
      text = target.textContent.trim();
    }
    var finish = function (ok) {
      if (!("copyLabel" in btn.dataset)) {
        btn.dataset.copyLabel = btn.textContent;
      }
      if (btn._copyTimer) {
        clearTimeout(btn._copyTimer);
      }
      btn.textContent = ok ? "Copied!" : "Copy failed";
      btn._copyTimer = setTimeout(function () {
        btn.textContent = btn.dataset.copyLabel;
        btn._copyTimer = null;
      }, 1500);
    };
    var fallbackAndFinish = function () {
      var ok = copyFallback(text);
      if (typeof btn.focus === "function") btn.focus({ preventScroll: true });
      finish(ok);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () { finish(true); },
        fallbackAndFinish
      );
    } else {
      fallbackAndFinish();
    }
  });

  // [data-confirm="<message>"]: ask before submitting the owning form.
  document.addEventListener("submit", function (e) {
    var el =
      e.submitter && e.submitter.hasAttribute("data-confirm")
        ? e.submitter
        : e.target.querySelector("[data-confirm]");
    if (el && !window.confirm(el.getAttribute("data-confirm"))) {
      e.preventDefault();
    }
  });

  // View switch (dashboard): Comfortable vs Iconized. The server renders the
  // effective mode from the browser cookie -> account default -> Comfortable.
  // Clicking a switch option updates the attribute and cookie in place; without
  // JavaScript the same links hit GetDashboard, which sets the cookie and
  // redirects.
  var viewOptions = document.querySelectorAll("[data-view-option]");
  if (viewOptions.length) {
    var applyView = function (mode) {
      document.body.setAttribute("data-app-view", mode);
      Array.prototype.forEach.call(viewOptions, function (option) {
        var active = option.getAttribute("data-view-option") === mode;
        option.classList.toggle("is-active", active);
        if (active) option.setAttribute("aria-current", "page");
        else option.removeAttribute("aria-current");
      });
      var secure = window.location.protocol === "https:" ? "; secure" : "";
      document.cookie =
        "passage_app_view=" + mode + "; path=/; max-age=31536000; samesite=lax" + secure;
    };
    // Preserve the old per-browser density choice from before this redesign.
    // If there is no new cookie yet, map standard/condensed to comfortable/
    // iconized, apply it, and drop the old key so clearing the cookie falls back
    // to the account default rather than resurrecting the old value.
    if (!/(^|;\s*)passage_app_view=/.test(document.cookie)) {
      var legacyDensity = null;
      try {
        legacyDensity = window.localStorage.getItem("passage.density");
      } catch (err) {
        legacyDensity = null;
      }
      if (legacyDensity === "condensed" || legacyDensity === "standard") {
        applyView(legacyDensity === "condensed" ? "iconized" : "comfortable");
        try {
          window.localStorage.removeItem("passage.density");
        } catch (err) {
          /* storage unavailable: the cookie is still set */
        }
      }
    }

    Array.prototype.forEach.call(viewOptions, function (option) {
      option.addEventListener("click", function (e) {
        var mode = option.getAttribute("data-view-option");
        if (mode !== "comfortable" && mode !== "iconized") return;
        e.preventDefault();
        applyView(mode);
      });
    });
  }

  // Command launcher (dashboard): Ctrl/Cmd+K on desktop, floating button on
  // mobile. The result rows are rendered server-side so type-ahead only filters
  // existing links; no JSON or extra request is involved.
  var commandLayer = document.getElementById("command-layer");
  if (commandLayer) {
    var commandInput = document.getElementById("command-input");
    var commandEmpty = document.getElementById("command-empty");
    var commandOpen = document.getElementById("command-open");
    var commandItems = Array.prototype.slice.call(
      commandLayer.querySelectorAll(".command-item")
    );
    var selectedItem = null;
    var lastFocus = null;

    var visibleItems = function () {
      return commandItems.filter(function (item) {
        return !item.hidden;
      });
    };

    var selectItem = function (item) {
      Array.prototype.forEach.call(commandItems, function (candidate) {
        candidate.classList.remove("is-selected");
        candidate.setAttribute("aria-selected", "false");
      });
      selectedItem = item || null;
      if (!selectedItem) {
        commandInput.removeAttribute("aria-activedescendant");
        return;
      }
      selectedItem.classList.add("is-selected");
      selectedItem.setAttribute("aria-selected", "true");
      commandInput.setAttribute("aria-activedescendant", selectedItem.id);
      selectedItem.scrollIntoView({ block: "nearest" });
    };

    var filterCommand = function () {
      var query = commandInput.value.trim().toLowerCase();
      var terms = query ? query.split(/\s+/) : [];
      commandItems.forEach(function (item) {
        var haystack = item.getAttribute("data-search") || "";
        var match = terms.every(function (term) {
          return haystack.indexOf(term) !== -1;
        });
        item.hidden = !match;
        item.setAttribute("aria-selected", "false");
        item.classList.remove("is-selected");
      });
      var visible = visibleItems();
      commandEmpty.hidden = visible.length > 0;
      commandInput.setAttribute("aria-expanded", visible.length > 0 ? "true" : "false");
      selectItem(visible.length ? visible[0] : null);
    };

    var openCommand = function () {
      lastFocus = document.activeElement;
      commandLayer.hidden = false;
      document.body.style.overflow = "hidden";
      commandInput.value = "";
      filterCommand();
      commandInput.focus();
    };

    var closeCommand = function () {
      commandLayer.hidden = true;
      document.body.style.overflow = "";
      if (lastFocus && typeof lastFocus.focus === "function") lastFocus.focus();
    };

    var moveSelection = function (delta) {
      var visible = visibleItems();
      if (!visible.length) return;
      var index = visible.indexOf(selectedItem);
      if (index === -1) index = delta > 0 ? -1 : 0;
      selectItem(visible[(index + delta + visible.length) % visible.length]);
    };

    commandInput.addEventListener("input", filterCommand);

    commandLayer.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        moveSelection(1);
        if (document.activeElement !== commandInput && selectedItem) selectedItem.focus();
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        moveSelection(-1);
        if (document.activeElement !== commandInput && selectedItem) selectedItem.focus();
        return;
      }
      if (e.key === "Enter") {
        if (!selectedItem) return;
        e.preventDefault();
        selectedItem.click();
        return;
      }
      if (e.key !== "Tab") return;
      var focusables = [commandInput].concat(visibleItems());
      var first = focusables[0];
      var last = focusables[focusables.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    });

    commandLayer.addEventListener("focusin", function (e) {
      var item = e.target.closest(".command-item");
      if (item && item !== selectedItem) selectItem(item);
    });

    commandLayer.addEventListener("click", function (e) {
      if (e.target.closest(".command-item")) closeCommand();
    });

    Array.prototype.forEach.call(
      commandLayer.querySelectorAll("[data-command-close]"),
      function (el) {
        el.addEventListener("click", closeCommand);
      }
    );
    if (commandOpen) {
      commandOpen.hidden = false;
      commandOpen.addEventListener("click", openCommand);
    }

    document.addEventListener("keydown", function (e) {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (commandLayer.hidden) openCommand();
        else commandInput.focus();
        return;
      }
      if (!commandLayer.hidden && e.key === "Escape") {
        e.preventDefault();
        closeCommand();
      }
    });
  }

  // #select-all-btn (user manage-access page): toggle every app_id checkbox.
  var selectAll = document.getElementById("select-all-btn");
  if (selectAll) {
    var boxes = function () {
      return Array.prototype.slice.call(document.querySelectorAll('input[name="app_id"]'));
    };
    var allChecked = function (list) {
      return list.length > 0 && list.every(function (cb) { return cb.checked; });
    };
    var updateLabel = function () {
      selectAll.textContent = allChecked(boxes()) ? "Deselect All" : "Select All";
    };
    selectAll.addEventListener("click", function () {
      var check = !allChecked(boxes());
      boxes().forEach(function (cb) { cb.checked = check; });
      updateLabel();
    });
    boxes().forEach(function (cb) {
      cb.addEventListener("change", updateLabel);
    });
    updateLabel();
  }

  // Split-button action menus ([data-split-menu], [data-split-toggle],
  // [data-split-panel]): fixed-position dropdowns that stay clear of
  // .table-wrap overflow clipping and close on outside click, Escape, Tab,
  // resize, or scroll outside the panel.
  var activeMenu = null;
  var activeToggle = null;
  var activePanel = null;

  var splitMenuItems = function (panel) {
    return Array.prototype.slice.call(panel.querySelectorAll('[role="menuitem"]'));
  };

  var positionSplitMenu = function (wrap, panel) {
    panel.style.top = "0px";
    panel.style.left = "0px";
    var wrapRect = wrap.getBoundingClientRect();
    var panelRect = panel.getBoundingClientRect();
    var pad = 8;
    var gap = 4;

    var left = wrapRect.right - panelRect.width;
    var maxLeft = window.innerWidth - panelRect.width - pad;
    if (left > maxLeft) left = maxLeft;
    if (left < pad) left = pad;

    var spaceBelow = window.innerHeight - wrapRect.bottom - pad;
    var spaceAbove = wrapRect.top - pad;
    var top = wrapRect.bottom + gap;
    if (spaceBelow < panelRect.height && spaceAbove > spaceBelow) {
      top = wrapRect.top - panelRect.height - gap;
    }
    var maxTop = window.innerHeight - panelRect.height - pad;
    if (top > maxTop) top = maxTop;
    if (top < pad) top = pad;

    panel.style.left = Math.round(left) + "px";
    panel.style.top = Math.round(top) + "px";
  };

  var closeSplitMenu = function (returnFocus) {
    if (!activeMenu) return;
    var toggle = activeToggle;
    activePanel.hidden = true;
    activePanel.style.top = "";
    activePanel.style.left = "";
    activeToggle.setAttribute("aria-expanded", "false");
    activeMenu = null;
    activeToggle = null;
    activePanel = null;
    if (returnFocus && toggle && typeof toggle.focus === "function") {
      toggle.focus();
    }
  };

  var openSplitMenu = function (menu, toggle, panel) {
    if (activeMenu && activeMenu !== menu) {
      closeSplitMenu(false);
    }
    activeMenu = menu;
    activeToggle = toggle;
    activePanel = panel;
    panel.hidden = false;
    toggle.setAttribute("aria-expanded", "true");
    positionSplitMenu(menu, panel);
  };

  document.addEventListener("click", function (e) {
    var toggle = e.target.closest ? e.target.closest("[data-split-toggle]") : null;
    if (toggle) {
      var menu = toggle.closest("[data-split-menu]");
      var panel = menu && menu.querySelector("[data-split-panel]");
      if (!menu || !panel) return;
      if (activeMenu === menu) {
        closeSplitMenu(false);
      } else {
        openSplitMenu(menu, toggle, panel);
      }
      return;
    }
    if (activePanel && !activePanel.contains(e.target)) {
      closeSplitMenu(false);
    }
  });

  document.addEventListener("keydown", function (e) {
    var toggle = e.target.closest ? e.target.closest("[data-split-toggle]") : null;
    if (toggle && e.key === "ArrowDown") {
      var menu = toggle.closest("[data-split-menu]");
      var panel = menu && menu.querySelector("[data-split-panel]");
      if (menu && panel) {
        e.preventDefault();
        if (activeMenu !== menu) openSplitMenu(menu, toggle, panel);
        var items = splitMenuItems(panel);
        if (items.length) items[0].focus();
      }
      return;
    }
    if (!activePanel) return;
    if (e.key === "Escape") {
      e.preventDefault();
      closeSplitMenu(true);
      return;
    }
    if (e.key === "Tab") {
      closeSplitMenu(activePanel.contains(e.target));
      return;
    }
    if (activePanel.contains(e.target)) {
      var menuItems = splitMenuItems(activePanel);
      if (!menuItems.length) return;
      var current = e.target.closest ? e.target.closest('[role="menuitem"]') : null;
      var idx = menuItems.indexOf(current);
      if (e.key === "ArrowDown") {
        e.preventDefault();
        menuItems[(idx + 1) % menuItems.length].focus();
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        menuItems[idx <= 0 ? menuItems.length - 1 : idx - 1].focus();
      } else if (e.key === "Home") {
        e.preventDefault();
        menuItems[0].focus();
      } else if (e.key === "End") {
        e.preventDefault();
        menuItems[menuItems.length - 1].focus();
      }
    }
  });

  window.addEventListener("resize", function () {
    if (activeMenu) closeSplitMenu(false);
  });

  document.addEventListener(
    "scroll",
    function (e) {
      if (!activeMenu) return;
      if (
        activePanel &&
        (e.target === activePanel ||
          (e.target instanceof Node && activePanel.contains(e.target)))
      ) {
        return;
      }
      closeSplitMenu(false);
    },
    true
  );
})();

// Autocomplete comboboxes ([data-combobox]): progressive-enhancement ARIA
// listbox filtering and selection over server-rendered options.
(function () {
  "use strict";

  var activeBox = null;
  var suppressFocusBox = null;

  var getParts = function (box) {
    if (!box) return null;
    var input = box.querySelector("[data-combobox-input]");
    var list = box.querySelector("[data-combobox-list]");
    if (!input || !list) return null;
    return {
      input: input,
      toggle: box.querySelector("[data-combobox-toggle]"),
      list: list,
      options: Array.prototype.slice.call(box.querySelectorAll("[data-combobox-option]")),
      empty: box.querySelector("[data-combobox-empty]")
    };
  };

  var visibleOptions = function (options) {
    return options.filter(function (opt) {
      return !opt.hidden;
    });
  };

  var syncSelected = function (input, options) {
    var val = input.value.trim();
    var matched = null;
    options.forEach(function (opt) {
      var isMatch = val !== "" && opt.getAttribute("data-value") === val;
      opt.setAttribute("aria-selected", isMatch ? "true" : "false");
      if (isMatch && !matched) matched = opt;
    });
    return matched;
  };

  var setActive = function (input, options, targetOpt) {
    options.forEach(function (opt) {
      opt.classList.remove("is-active");
    });
    if (targetOpt && !targetOpt.hidden) {
      targetOpt.classList.add("is-active");
      if (targetOpt.id) {
        input.setAttribute("aria-activedescendant", targetOpt.id);
      }
      if (typeof targetOpt.scrollIntoView === "function") {
        targetOpt.scrollIntoView({ block: "nearest" });
      }
    } else {
      input.removeAttribute("aria-activedescendant");
    }
  };

  var closeList = function (box) {
    var parts = getParts(box);
    if (!parts) return;
    parts.list.hidden = true;
    parts.input.setAttribute("aria-expanded", "false");
    setActive(parts.input, parts.options, null);
    if (activeBox === box) activeBox = null;
  };

  var openList = function (box) {
    var parts = getParts(box);
    if (!parts) return;
    if (activeBox && activeBox !== box) {
      closeList(activeBox);
    }
    activeBox = box;
    parts.options.forEach(function (opt) {
      opt.hidden = false;
    });
    if (parts.empty) {
      parts.empty.hidden = parts.options.length > 0;
    }
    var selected = syncSelected(parts.input, parts.options);
    parts.list.hidden = false;
    parts.input.setAttribute("aria-expanded", "true");
    var visible = visibleOptions(parts.options);
    var initial = selected && !selected.hidden ? selected : (visible.length ? visible[0] : null);
    setActive(parts.input, parts.options, initial);
  };

  var filterList = function (box) {
    var parts = getParts(box);
    if (!parts) return;
    if (activeBox && activeBox !== box) {
      closeList(activeBox);
    }
    activeBox = box;
    var query = parts.input.value.trim().toLowerCase();
    parts.options.forEach(function (opt) {
      var val = (opt.getAttribute("data-value") || "").toLowerCase();
      var text = (opt.textContent || "").toLowerCase();
      var match = !query || val.indexOf(query) !== -1 || text.indexOf(query) !== -1;
      opt.hidden = !match;
    });
    var visible = visibleOptions(parts.options);
    if (parts.empty) {
      parts.empty.hidden = visible.length > 0;
    }
    syncSelected(parts.input, parts.options);
    parts.list.hidden = false;
    parts.input.setAttribute("aria-expanded", "true");
    setActive(parts.input, parts.options, visible.length ? visible[0] : null);
  };

  var selectOption = function (box, opt) {
    var parts = getParts(box);
    if (!parts || !opt) return;
    parts.input.value = opt.getAttribute("data-value") || "";
    syncSelected(parts.input, parts.options);
    closeList(box);
    suppressFocusBox = box;
    parts.input.focus();
    suppressFocusBox = null;
  };

  document.addEventListener("focusin", function (e) {
    var input = e.target.closest ? e.target.closest("[data-combobox-input]") : null;
    if (input) {
      var box = input.closest("[data-combobox]");
      if (box && suppressFocusBox !== box) {
        openList(box);
      }
      return;
    }
    if (activeBox && !activeBox.contains(e.target)) {
      closeList(activeBox);
    }
  });

  document.addEventListener("input", function (e) {
    var input = e.target.closest ? e.target.closest("[data-combobox-input]") : null;
    if (!input) return;
    var box = input.closest("[data-combobox]");
    if (box) filterList(box);
  });

  document.addEventListener("keydown", function (e) {
    var input = e.target.closest ? e.target.closest("[data-combobox-input]") : null;
    if (!input) return;
    var box = input.closest("[data-combobox]");
    var parts = getParts(box);
    if (!parts) return;

    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (parts.list.hidden) {
        openList(box);
        return;
      }
      var visible = visibleOptions(parts.options);
      if (!visible.length) return;
      var current = box.querySelector("[data-combobox-option].is-active");
      var idx = visible.indexOf(current);
      var delta = e.key === "ArrowDown" ? 1 : -1;
      if (idx === -1) {
        setActive(parts.input, parts.options, visible[delta > 0 ? 0 : visible.length - 1]);
      } else {
        setActive(parts.input, parts.options, visible[(idx + delta + visible.length) % visible.length]);
      }
      return;
    }

    if (e.key === "Enter") {
      if (!parts.list.hidden) {
        var activeOpt = box.querySelector("[data-combobox-option].is-active");
        if (activeOpt && !activeOpt.hidden) {
          e.preventDefault();
          selectOption(box, activeOpt);
        }
      }
      return;
    }

    if (e.key === "Escape") {
      if (!parts.list.hidden) {
        e.preventDefault();
        closeList(box);
      }
      return;
    }

    if (e.key === "Tab") {
      if (!parts.list.hidden) {
        closeList(box);
      }
    }
  });

  document.addEventListener("mousedown", function (e) {
    var opt = e.target.closest ? e.target.closest("[data-combobox-option]") : null;
    if (opt) {
      e.preventDefault();
    }
  });

  document.addEventListener("click", function (e) {
    var opt = e.target.closest ? e.target.closest("[data-combobox-option]") : null;
    if (opt) {
      var optBox = opt.closest("[data-combobox]");
      if (optBox) selectOption(optBox, opt);
      return;
    }

    var toggle = e.target.closest ? e.target.closest("[data-combobox-toggle]") : null;
    if (toggle) {
      var toggleBox = toggle.closest("[data-combobox]");
      var parts = getParts(toggleBox);
      if (!parts) return;
      if (parts.list.hidden) {
        openList(toggleBox);
        suppressFocusBox = toggleBox;
        parts.input.focus();
        suppressFocusBox = null;
      } else {
        closeList(toggleBox);
      }
      return;
    }

    if (activeBox && !activeBox.contains(e.target)) {
      closeList(activeBox);
    }
  });
})();
