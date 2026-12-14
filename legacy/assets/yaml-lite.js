(function (root) {
  "use strict";

  function fail(line, message) {
    throw new Error("Line " + line + ": " + message);
  }

  function stripComment(text) {
    var quote = "", escaped = false;
    for (var i = 0; i < text.length; i++) {
      var c = text[i];
      if (escaped) { escaped = false; continue; }
      if (quote === '"' && c === "\\") { escaped = true; continue; }
      if (quote && c === quote) {
        if (quote === "'" && text[i + 1] === "'") { i++; continue; }
        quote = "";
      } else if (!quote && (c === "'" || c === '"')) {
        quote = c;
      } else if (!quote && c === "#" && (i === 0 || /\s/.test(text[i - 1]))) {
        return text.slice(0, i).trimEnd();
      }
    }
    return text.trimEnd();
  }

  function splitPair(text) {
    var quote = "", escaped = false;
    for (var i = 0; i < text.length; i++) {
      var c = text[i];
      if (escaped) { escaped = false; continue; }
      if (quote === '"' && c === "\\") { escaped = true; continue; }
      if (quote && c === quote) {
        if (quote === "'" && text[i + 1] === "'") { i++; continue; }
        quote = "";
      } else if (!quote && (c === "'" || c === '"')) {
        quote = c;
      } else if (!quote && c === ":" && (i + 1 === text.length || /\s/.test(text[i + 1]))) {
        return [text.slice(0, i).trim(), text.slice(i + 1).trim()];
      }
    }
    return null;
  }

  function splitFlow(text, line) {
    var values = [], start = 0, quote = "", escaped = false;
    for (var i = 0; i < text.length; i++) {
      var c = text[i];
      if (escaped) { escaped = false; continue; }
      if (quote === '"' && c === "\\") { escaped = true; continue; }
      if (quote && c === quote) {
        if (quote === "'" && text[i + 1] === "'") { i++; continue; }
        quote = "";
      } else if (!quote && (c === "'" || c === '"')) {
        quote = c;
      } else if (!quote && c === ",") {
        values.push(scalar(text.slice(start, i).trim(), line));
        start = i + 1;
      }
    }
    if (quote) fail(line, "Unclosed quoted value.");
    var last = text.slice(start).trim();
    if (last) values.push(scalar(last, line));
    return values;
  }

  function scalar(text, line) {
    if (!text) return "";
    if (text[0] === "[") {
      if (text[text.length - 1] !== "]") fail(line, "Unclosed inline list.");
      return splitFlow(text.slice(1, -1), line);
    }
    if (text[0] === "{") fail(line, "Inline mappings are not supported.");
    if (text[0] === '"') {
      try { return JSON.parse(text); } catch (e) { fail(line, "Invalid double-quoted value."); }
    }
    if (text[0] === "'") {
      if (text[text.length - 1] !== "'") fail(line, "Unclosed single-quoted value.");
      return text.slice(1, -1).replace(/''/g, "'");
    }
    if (/^(null|~)$/i.test(text)) return null;
    if (/^(true|false)$/i.test(text)) return text.toLowerCase() === "true";
    if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(text)) return Number(text);
    return text;
  }

  function load(source) {
    if (typeof source !== "string") throw new Error("YAML input must be a string.");
    var lines = [];
    source.replace(/^\uFEFF/, "").split(/\r?\n/).forEach(function (raw, index) {
      if (/\t/.test(raw)) fail(index + 1, "Tabs are not allowed for indentation.");
      var clean = stripComment(raw);
      if (!clean.trim() || /^\s*(---|\.\.\.)\s*$/.test(clean)) return;
      var indent = clean.match(/^ */)[0].length;
      lines.push({ indent: indent, text: clean.slice(indent).trimEnd(), line: index + 1 });
    });
    if (!lines.length) return null;

    var at = 0;
    function readPair(text, indent, line, target) {
      var pair = splitPair(text);
      if (!pair || !pair[0]) fail(line, "Expected a mapping key followed by ':'.");
      var key = scalar(pair[0], line);
      if (typeof key !== "string") fail(line, "Mapping keys must be strings.");
      var value;
      if (pair[1]) value = scalar(pair[1], line);
      else if (at < lines.length && lines[at].indent > indent) value = block(lines[at].indent);
      else value = null;
      target[key] = value;
    }

    function mapping(indent, target) {
      target = target || {};
      while (at < lines.length && lines[at].indent === indent && !/^-($|\s)/.test(lines[at].text)) {
        var current = lines[at++];
        readPair(current.text, indent, current.line, target);
      }
      return target;
    }

    function sequence(indent) {
      var result = [];
      while (at < lines.length && lines[at].indent === indent && /^-($|\s)/.test(lines[at].text)) {
        var current = lines[at++], item = current.text.slice(1).trim();
        if (!item) {
          if (at < lines.length && lines[at].indent > indent) result.push(block(lines[at].indent));
          else result.push(null);
          continue;
        }
        var pair = splitPair(item);
        if (!pair) {
          result.push(scalar(item, current.line));
          if (at < lines.length && lines[at].indent > indent) fail(lines[at].line, "Unexpected nested content after a scalar list item.");
          continue;
        }
        var object = {};
        readPair(item, indent + 2, current.line, object);
        while (at < lines.length && lines[at].indent > indent) {
          if (lines[at].indent !== indent + 2 || /^-($|\s)/.test(lines[at].text)) {
            fail(lines[at].line, "Unexpected indentation in a list of mappings.");
          }
          var member = lines[at++];
          readPair(member.text, indent + 2, member.line, object);
        }
        result.push(object);
      }
      return result;
    }

    function block(indent) {
      if (at >= lines.length || lines[at].indent !== indent) fail(lines[at] ? lines[at].line : 1, "Invalid indentation.");
      return /^-($|\s)/.test(lines[at].text) ? sequence(indent) : mapping(indent);
    }

    var result = block(lines[0].indent);
    if (at < lines.length) fail(lines[at].line, "Unexpected indentation or unsupported YAML syntax.");
    return result;
  }

  var api = { load: load };
  root.jsyaml = api;
  if (typeof module === "object" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
