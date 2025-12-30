#!/usr/bin/env python3
"""
API Mismatch Detector
=====================
Analyzes a codebase to find mismatches between:
- Frontend API calls and backend route definitions
- Function/method calls and their definitions
- Inter-module communication gaps

Usage:
    python detector.py /path/to/project
    python detector.py /path/to/project --output report.html
    python detector.py /path/to/project --format text
"""

import os
import re
import sys
import json
import argparse
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional
from collections import defaultdict


@dataclass
class APIEndpoint:
    """Represents a backend API endpoint definition"""
    path: str
    methods: list
    file: str
    line: int
    function_name: str
    
    def __hash__(self):
        return hash((self.path, tuple(self.methods)))


@dataclass
class APICall:
    """Represents a frontend API call"""
    path: str
    method: str
    file: str
    line: int
    raw_code: str
    
    def __hash__(self):
        return hash((self.path, self.method, self.file, self.line))


@dataclass
class FunctionDef:
    """Represents a function/method definition"""
    name: str
    class_name: Optional[str]
    file: str
    line: int
    params: list
    is_static: bool = False
    
    @property
    def full_name(self):
        if self.class_name:
            return f"{self.class_name}.{self.name}"
        return self.name


@dataclass
class FunctionCall:
    """Represents a function/method call"""
    name: str
    class_name: Optional[str]
    file: str
    line: int
    raw_code: str
    
    @property
    def full_name(self):
        if self.class_name:
            return f"{self.class_name}.{self.name}"
        return self.name


@dataclass
class Mismatch:
    """Represents a detected mismatch"""
    type: str  # 'missing_endpoint', 'missing_function', 'method_mismatch', 'orphan_endpoint'
    severity: str  # 'error', 'warning', 'info'
    source: object  # The call that has no target
    target: object  # The expected target (if partially matched)
    message: str
    suggestion: str = ""


class APIDetector:
    """Detects API endpoints and calls in a codebase"""
    
    # Flask/FastAPI route patterns
    FLASK_ROUTE_PATTERN = re.compile(
        r'@(?:app|blueprint|bp)\.route\s*\(\s*[\'"](/[^\'"]+)[\'"]\s*'
        r'(?:,\s*methods\s*=\s*\[([^\]]+)\])?',
        re.DOTALL
    )
    
    FASTAPI_ROUTE_PATTERN = re.compile(
        r'@(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*[\'"]([^\'"]+)[\'"]',
        re.IGNORECASE
    )
    
    # JavaScript fetch patterns - match fetch call and look for method in same statement
    JS_FETCH_PATTERN = re.compile(
        r'fetch\s*\(\s*[\'"`]([^\'"` ]+)[\'"`]\s*\)',
    )
    
    JS_FETCH_WITH_OPTIONS_PATTERN = re.compile(
        r'fetch\s*\(\s*[\'"`]([^\'"` ]+)[\'"`]\s*,\s*\{[^}]*?method\s*:\s*[\'"](\w+)[\'"][^}]*?\}',
        re.DOTALL
    )
    
    JS_FETCH_TEMPLATE_PATTERN = re.compile(
        r'fetch\s*\(\s*`([^`]+)`\s*\)',
    )
    
    JS_FETCH_TEMPLATE_WITH_OPTIONS_PATTERN = re.compile(
        r'fetch\s*\(\s*`([^`]+)`\s*,\s*\{[^}]*?method\s*:\s*[\'"](\w+)[\'"][^}]*?\}',
        re.DOTALL
    )
    
    # Axios patterns
    JS_AXIOS_PATTERN = re.compile(
        r'axios\.(get|post|put|delete|patch)\s*\(\s*[\'"`]([^\'"` ]+)[\'"`]',
        re.IGNORECASE
    )
    
    def __init__(self, project_path: str):
        self.project_path = Path(project_path)
        self.endpoints: list[APIEndpoint] = []
        self.api_calls: list[APICall] = []
        
    def scan(self):
        """Scan the project for endpoints and calls"""
        for root, dirs, files in os.walk(self.project_path):
            # Skip common non-source directories
            dirs[:] = [d for d in dirs if d not in {
                'node_modules', '__pycache__', '.git', 'venv', 'env',
                'dist', 'build', '.next', 'vendor'
            }]
            
            for file in files:
                filepath = Path(root) / file
                
                if file.endswith('.py'):
                    self._scan_python_file(filepath)
                elif file.endswith(('.js', '.ts', '.jsx', '.tsx')):
                    self._scan_js_file(filepath)
    
    def _scan_python_file(self, filepath: Path):
        """Scan Python file for Flask/FastAPI routes"""
        try:
            content = filepath.read_text(encoding='utf-8', errors='ignore')
            lines = content.split('\n')
        except Exception:
            return
        
        # Find Flask routes
        for match in self.FLASK_ROUTE_PATTERN.finditer(content):
            path = match.group(1)
            methods_str = match.group(2)
            
            if methods_str:
                methods = [m.strip().strip("'\"").upper() for m in methods_str.split(',')]
            else:
                methods = ['GET']
            
            # Find line number
            line_num = content[:match.start()].count('\n') + 1
            
            # Find function name (next def after decorator)
            func_match = re.search(r'def\s+(\w+)', content[match.end():])
            func_name = func_match.group(1) if func_match else 'unknown'
            
            self.endpoints.append(APIEndpoint(
                path=path,
                methods=methods,
                file=str(filepath.relative_to(self.project_path)),
                line=line_num,
                function_name=func_name
            ))
        
        # Find FastAPI routes
        for match in self.FASTAPI_ROUTE_PATTERN.finditer(content):
            method = match.group(1).upper()
            path = match.group(2)
            line_num = content[:match.start()].count('\n') + 1
            
            func_match = re.search(r'(?:async\s+)?def\s+(\w+)', content[match.end():])
            func_name = func_match.group(1) if func_match else 'unknown'
            
            self.endpoints.append(APIEndpoint(
                path=path,
                methods=[method],
                file=str(filepath.relative_to(self.project_path)),
                line=line_num,
                function_name=func_name
            ))
    
    def _scan_js_file(self, filepath: Path):
        """Scan JavaScript/TypeScript file for API calls"""
        try:
            content = filepath.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            return
        
        rel_path = str(filepath.relative_to(self.project_path))
        found_calls = set()  # Track to avoid duplicates
        
        # Find fetch calls with explicit method (template literals)
        for match in self.JS_FETCH_TEMPLATE_WITH_OPTIONS_PATTERN.finditer(content):
            path = match.group(1)
            method = match.group(2).upper()
            line_num = content[:match.start()].count('\n') + 1
            key = (path, method, line_num)
            if key not in found_calls:
                found_calls.add(key)
                self.api_calls.append(APICall(
                    path=path,
                    method=method,
                    file=rel_path,
                    line=line_num,
                    raw_code=content[match.start():match.end()][:100]
                ))
        
        # Find fetch calls with explicit method (regular strings)
        for match in self.JS_FETCH_WITH_OPTIONS_PATTERN.finditer(content):
            path = match.group(1)
            method = match.group(2).upper()
            line_num = content[:match.start()].count('\n') + 1
            key = (path, method, line_num)
            if key not in found_calls:
                found_calls.add(key)
                self.api_calls.append(APICall(
                    path=path,
                    method=method,
                    file=rel_path,
                    line=line_num,
                    raw_code=content[match.start():match.end()][:100]
                ))
        
        # Find simple fetch calls without options (default GET) - template literals
        for match in self.JS_FETCH_TEMPLATE_PATTERN.finditer(content):
            path = match.group(1)
            line_num = content[:match.start()].count('\n') + 1
            # Check if this line already has a match with explicit method
            if not any(k[2] == line_num for k in found_calls):
                key = (path, 'GET', line_num)
                if key not in found_calls:
                    found_calls.add(key)
                    self.api_calls.append(APICall(
                        path=path,
                        method='GET',
                        file=rel_path,
                        line=line_num,
                        raw_code=content[match.start():match.end()][:100]
                    ))
        
        # Find simple fetch calls without options (default GET) - regular strings
        for match in self.JS_FETCH_PATTERN.finditer(content):
            path = match.group(1)
            line_num = content[:match.start()].count('\n') + 1
            if not any(k[2] == line_num for k in found_calls):
                key = (path, 'GET', line_num)
                if key not in found_calls:
                    found_calls.add(key)
                    self.api_calls.append(APICall(
                        path=path,
                        method='GET',
                        file=rel_path,
                        line=line_num,
                        raw_code=content[match.start():match.end()][:100]
                    ))
        
        # Find axios calls
        for match in self.JS_AXIOS_PATTERN.finditer(content):
            method = match.group(1).upper()
            path = match.group(2)
            line_num = content[:match.start()].count('\n') + 1
            key = (path, method, line_num)
            if key not in found_calls:
                found_calls.add(key)
                self.api_calls.append(APICall(
                    path=path,
                    method=method,
                    file=rel_path,
                    line=line_num,
                    raw_code=match.group(0)[:100]
                ))


class FunctionDetector:
    """Detects function definitions and calls"""
    
    # Python patterns
    PY_CLASS_PATTERN = re.compile(r'^class\s+(\w+)', re.MULTILINE)
    PY_METHOD_PATTERN = re.compile(
        r'^(\s*)(?:@staticmethod\s+)?(?:@classmethod\s+)?def\s+(\w+)\s*\(([^)]*)\)',
        re.MULTILINE
    )
    PY_CALL_PATTERN = re.compile(r'(\w+)\.(\w+)\s*\(')
    
    # JavaScript patterns
    JS_FUNC_PATTERN = re.compile(
        r'(?:async\s+)?function\s+(\w+)\s*\(([^)]*)\)|'
        r'(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?\([^)]*\)\s*=>|'
        r'(\w+)\s*:\s*(?:async\s+)?(?:function)?\s*\([^)]*\)',
        re.MULTILINE
    )
    
    def __init__(self, project_path: str):
        self.project_path = Path(project_path)
        self.definitions: list[FunctionDef] = []
        self.calls: list[FunctionCall] = []
        self.class_methods: dict[str, set] = defaultdict(set)
        
    def scan(self):
        """Scan the project for function definitions and calls"""
        for root, dirs, files in os.walk(self.project_path):
            dirs[:] = [d for d in dirs if d not in {
                'node_modules', '__pycache__', '.git', 'venv', 'env',
                'dist', 'build', '.next', 'vendor'
            }]
            
            for file in files:
                filepath = Path(root) / file
                
                if file.endswith('.py'):
                    self._scan_python_file(filepath)
                elif file.endswith(('.js', '.ts', '.jsx', '.tsx')):
                    self._scan_js_file(filepath)
    
    def _scan_python_file(self, filepath: Path):
        """Scan Python file for class methods and function calls"""
        try:
            content = filepath.read_text(encoding='utf-8', errors='ignore')
            lines = content.split('\n')
        except Exception:
            return
        
        rel_path = str(filepath.relative_to(self.project_path))
        
        # Find classes and their methods
        current_class = None
        class_indent = 0
        
        for i, line in enumerate(lines, 1):
            # Check for class definition
            class_match = self.PY_CLASS_PATTERN.match(line)
            if class_match:
                current_class = class_match.group(1)
                class_indent = len(line) - len(line.lstrip())
                continue
            
            # Check for method/function definition
            method_match = self.PY_METHOD_PATTERN.match(line)
            if method_match:
                indent = len(method_match.group(1))
                method_name = method_match.group(2)
                params_str = method_match.group(3)
                
                # Determine if this is a class method or standalone function
                if current_class and indent > class_indent:
                    is_static = '@staticmethod' in lines[i-2] if i > 1 else False
                    self.definitions.append(FunctionDef(
                        name=method_name,
                        class_name=current_class,
                        file=rel_path,
                        line=i,
                        params=[p.strip().split(':')[0].split('=')[0].strip() 
                               for p in params_str.split(',') if p.strip()],
                        is_static=is_static
                    ))
                    self.class_methods[current_class].add(method_name)
                else:
                    # Reset class context for top-level functions
                    if indent == 0:
                        current_class = None
                    self.definitions.append(FunctionDef(
                        name=method_name,
                        class_name=None,
                        file=rel_path,
                        line=i,
                        params=[p.strip().split(':')[0].split('=')[0].strip() 
                               for p in params_str.split(',') if p.strip()]
                    ))
        
        # Find method calls (ClassName.method_name pattern)
        for i, line in enumerate(lines, 1):
            for match in self.PY_CALL_PATTERN.finditer(line):
                class_name = match.group(1)
                method_name = match.group(2)
                
                # Skip common non-class calls
                if class_name.lower() in {'self', 'cls', 'os', 'sys', 'json', 're', 
                                          'path', 'str', 'int', 'list', 'dict', 'set',
                                          'logger', 'logging', 'datetime', 'time'}:
                    continue
                
                self.calls.append(FunctionCall(
                    name=method_name,
                    class_name=class_name,
                    file=rel_path,
                    line=i,
                    raw_code=line.strip()[:100]
                ))
    
    def _scan_js_file(self, filepath: Path):
        """Scan JavaScript file for function definitions"""
        try:
            content = filepath.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            return
        
        rel_path = str(filepath.relative_to(self.project_path))
        
        for match in self.JS_FUNC_PATTERN.finditer(content):
            # Get the function name from whichever group matched
            func_name = match.group(1) or match.group(3) or match.group(4)
            if func_name:
                line_num = content[:match.start()].count('\n') + 1
                self.definitions.append(FunctionDef(
                    name=func_name,
                    class_name=None,
                    file=rel_path,
                    line=line_num,
                    params=[]
                ))


class MismatchAnalyzer:
    """Analyzes and finds mismatches between calls and definitions"""
    
    def __init__(self, api_detector: APIDetector, func_detector: FunctionDetector):
        self.api_detector = api_detector
        self.func_detector = func_detector
        self.mismatches: list[Mismatch] = []
        
    def analyze(self):
        """Run all mismatch analyses"""
        self._analyze_api_mismatches()
        self._analyze_function_mismatches()
        self._find_orphan_endpoints()
        return self.mismatches
    
    def _normalize_path(self, path: str) -> str:
        """Normalize API path for comparison (handle template variables)"""
        # Replace ${...} template literals with placeholder
        path = re.sub(r'\$\{[^}]+\}', '{id}', path)
        # Replace Flask-style <param> with placeholder
        path = re.sub(r'<[^>]+>', '{id}', path)
        # Remove query strings
        path = path.split('?')[0]
        return path
    
    def _paths_match(self, call_path: str, endpoint_path: str) -> bool:
        """Check if a call path matches an endpoint path"""
        call_norm = self._normalize_path(call_path)
        endpoint_norm = self._normalize_path(endpoint_path)
        
        # Direct match
        if call_norm == endpoint_norm:
            return True
        
        # Pattern match (endpoint has {id} placeholders)
        # Replace {id} with a pattern that matches any path segment
        endpoint_pattern = re.escape(endpoint_norm).replace(r'\{id\}', r'[^/]+')
        endpoint_pattern = f'^{endpoint_pattern}$'
        if re.match(endpoint_pattern, call_norm):
            return True
        
        # Also try matching call_norm against endpoint with Flask-style <param>
        # Convert Flask <param> to regex
        flask_pattern = re.sub(r'<[^>]+>', r'[^/]+', endpoint_path)
        flask_pattern = f'^{re.escape(flask_pattern).replace(chr(92) + "[^/]+", "[^/]+")}$'
        if re.match(flask_pattern, call_norm):
            return True
        
        return False
    
    def _analyze_api_mismatches(self):
        """Find API calls that don't match any endpoint"""
        for call in self.api_detector.api_calls:
            # Skip non-API paths
            if not call.path.startswith('/api'):
                continue
            
            matched = False
            partial_match = None
            
            for endpoint in self.api_detector.endpoints:
                if self._paths_match(call.path, endpoint.path):
                    # Path matches, check method
                    if call.method in endpoint.methods:
                        matched = True
                        break
                    else:
                        partial_match = endpoint
            
            if not matched:
                if partial_match:
                    # Path matched but method didn't
                    self.mismatches.append(Mismatch(
                        type='method_mismatch',
                        severity='error',
                        source=call,
                        target=partial_match,
                        message=f"API call uses {call.method} but endpoint only accepts {partial_match.methods}",
                        suggestion=f"Change method to one of: {', '.join(partial_match.methods)}"
                    ))
                else:
                    # No matching endpoint at all
                    # Try to find similar paths
                    similar = self._find_similar_endpoint(call.path)
                    suggestion = f"Did you mean: {similar.path}?" if similar else "Check if endpoint exists"
                    
                    self.mismatches.append(Mismatch(
                        type='missing_endpoint',
                        severity='error',
                        source=call,
                        target=similar,
                        message=f"No backend endpoint found for {call.method} {call.path}",
                        suggestion=suggestion
                    ))
    
    def _find_similar_endpoint(self, path: str) -> Optional[APIEndpoint]:
        """Find an endpoint with a similar path"""
        path_parts = path.split('/')
        best_match = None
        best_score = 0
        
        for endpoint in self.api_detector.endpoints:
            endpoint_parts = endpoint.path.split('/')
            
            # Count matching parts
            score = sum(1 for a, b in zip(path_parts, endpoint_parts) 
                       if a == b or b.startswith('<') or a.startswith('{'))
            
            if score > best_score:
                best_score = score
                best_match = endpoint
        
        return best_match if best_score >= 2 else None
    
    def _analyze_function_mismatches(self):
        """Find function calls that don't match any definition"""
        # Build lookup of defined methods per class
        defined_methods = self.func_detector.class_methods
        
        for call in self.func_detector.calls:
            if call.class_name and call.class_name in defined_methods:
                if call.name not in defined_methods[call.class_name]:
                    # Method doesn't exist in class
                    similar = self._find_similar_method(call.class_name, call.name)
                    suggestion = f"Did you mean: {similar}?" if similar else ""
                    
                    self.mismatches.append(Mismatch(
                        type='missing_function',
                        severity='error',
                        source=call,
                        target=None,
                        message=f"Method {call.class_name}.{call.name}() not found",
                        suggestion=suggestion
                    ))
    
    def _find_similar_method(self, class_name: str, method_name: str) -> Optional[str]:
        """Find a similar method name in the class"""
        if class_name not in self.func_detector.class_methods:
            return None
        
        methods = self.func_detector.class_methods[class_name]
        
        # Simple similarity: common prefix or suffix
        for method in methods:
            if (method.startswith(method_name[:3]) or 
                method.endswith(method_name[-3:]) or
                method_name in method or method in method_name):
                return f"{class_name}.{method}()"
        
        return None
    
    def _find_orphan_endpoints(self):
        """Find endpoints that are never called"""
        called_paths = set()
        
        for call in self.api_detector.api_calls:
            called_paths.add(self._normalize_path(call.path))
        
        for endpoint in self.api_detector.endpoints:
            endpoint_norm = self._normalize_path(endpoint.path)
            
            # Check if any call matches this endpoint
            is_called = any(
                self._paths_match(call_path, endpoint.path)
                for call_path in called_paths
            )
            
            if not is_called:
                self.mismatches.append(Mismatch(
                    type='orphan_endpoint',
                    severity='info',
                    source=endpoint,
                    target=None,
                    message=f"Endpoint {endpoint.path} is defined but never called from frontend",
                    suggestion="This may be intentional (called from external services) or dead code"
                ))


class ReportGenerator:
    """Generates reports from mismatch analysis"""
    
    SEVERITY_COLORS = {
        'error': '\033[91m',    # Red
        'warning': '\033[93m',  # Yellow
        'info': '\033[94m',     # Blue
    }
    RESET = '\033[0m'
    
    SEVERITY_ICONS = {
        'error': '❌',
        'warning': '⚠️',
        'info': 'ℹ️',
    }
    
    def __init__(self, mismatches: list[Mismatch], api_detector: APIDetector, func_detector: FunctionDetector):
        self.mismatches = mismatches
        self.api_detector = api_detector
        self.func_detector = func_detector
    
    def generate_text(self) -> str:
        """Generate a text report"""
        lines = []
        lines.append("=" * 70)
        lines.append("API MISMATCH DETECTOR REPORT")
        lines.append("=" * 70)
        lines.append("")
        
        # Summary
        errors = sum(1 for m in self.mismatches if m.severity == 'error')
        warnings = sum(1 for m in self.mismatches if m.severity == 'warning')
        infos = sum(1 for m in self.mismatches if m.severity == 'info')
        
        lines.append(f"Summary: {errors} errors, {warnings} warnings, {infos} info")
        lines.append(f"Scanned: {len(self.api_detector.endpoints)} endpoints, "
                    f"{len(self.api_detector.api_calls)} API calls, "
                    f"{len(self.func_detector.definitions)} functions")
        lines.append("")
        
        if not self.mismatches:
            lines.append("✅ No mismatches detected!")
            return "\n".join(lines)
        
        # Group by type
        by_type = defaultdict(list)
        for m in self.mismatches:
            by_type[m.type].append(m)
        
        type_titles = {
            'missing_endpoint': '🔴 MISSING ENDPOINTS (Frontend calls with no backend)',
            'method_mismatch': '🟡 METHOD MISMATCHES (Wrong HTTP method)',
            'missing_function': '🔴 MISSING FUNCTIONS (Calls to undefined methods)',
            'orphan_endpoint': '🔵 ORPHAN ENDPOINTS (Defined but never called)',
        }
        
        for mtype, title in type_titles.items():
            if mtype in by_type:
                lines.append("")
                lines.append(title)
                lines.append("-" * 60)
                
                for m in by_type[mtype]:
                    icon = self.SEVERITY_ICONS[m.severity]
                    lines.append(f"  {icon} {m.message}")
                    
                    if isinstance(m.source, APICall):
                        lines.append(f"     📍 {m.source.file}:{m.source.line}")
                        lines.append(f"     📝 {m.source.raw_code}")
                    elif isinstance(m.source, FunctionCall):
                        lines.append(f"     📍 {m.source.file}:{m.source.line}")
                        lines.append(f"     📝 {m.source.raw_code}")
                    elif isinstance(m.source, APIEndpoint):
                        lines.append(f"     📍 {m.source.file}:{m.source.line}")
                        lines.append(f"     📝 {m.source.methods} -> {m.source.function_name}()")
                    
                    if m.suggestion:
                        lines.append(f"     💡 {m.suggestion}")
                    lines.append("")
        
        return "\n".join(lines)
    
    def generate_html(self) -> str:
        """Generate an HTML report with visual representation"""
        html = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>API Mismatch Report</title>
    <style>
        :root {
            --bg: #1a1a2e;
            --card-bg: #16213e;
            --text: #eee;
            --text-muted: #888;
            --error: #e74c3c;
            --warning: #f39c12;
            --info: #3498db;
            --success: #2ecc71;
            --border: #333;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: var(--bg);
            color: var(--text);
            padding: 2rem;
            line-height: 1.6;
        }
        h1 { margin-bottom: 1rem; }
        .summary {
            display: flex;
            gap: 1rem;
            margin-bottom: 2rem;
            flex-wrap: wrap;
        }
        .stat {
            background: var(--card-bg);
            padding: 1rem 1.5rem;
            border-radius: 8px;
            border-left: 4px solid var(--border);
        }
        .stat.error { border-color: var(--error); }
        .stat.warning { border-color: var(--warning); }
        .stat.info { border-color: var(--info); }
        .stat.success { border-color: var(--success); }
        .stat-value { font-size: 2rem; font-weight: bold; }
        .stat-label { color: var(--text-muted); font-size: 0.9rem; }
        
        .section { margin-bottom: 2rem; }
        .section-title {
            font-size: 1.2rem;
            margin-bottom: 1rem;
            padding-bottom: 0.5rem;
            border-bottom: 1px solid var(--border);
        }
        
        .mismatch {
            background: var(--card-bg);
            border-radius: 8px;
            padding: 1rem;
            margin-bottom: 1rem;
            border-left: 4px solid var(--border);
        }
        .mismatch.error { border-color: var(--error); }
        .mismatch.warning { border-color: var(--warning); }
        .mismatch.info { border-color: var(--info); }
        
        .mismatch-header {
            display: flex;
            align-items: center;
            gap: 0.5rem;
            margin-bottom: 0.5rem;
        }
        .mismatch-icon { font-size: 1.2rem; }
        .mismatch-message { font-weight: 500; }
        .mismatch-location {
            color: var(--text-muted);
            font-size: 0.9rem;
            font-family: monospace;
        }
        .mismatch-code {
            background: rgba(0,0,0,0.3);
            padding: 0.5rem;
            border-radius: 4px;
            font-family: monospace;
            font-size: 0.85rem;
            margin: 0.5rem 0;
            overflow-x: auto;
        }
        .mismatch-suggestion {
            color: var(--success);
            font-size: 0.9rem;
        }
        
        /* Visual flow diagram */
        .flow-diagram {
            background: var(--card-bg);
            border-radius: 8px;
            padding: 1.5rem;
            margin-bottom: 2rem;
            overflow-x: auto;
        }
        .flow-row {
            display: flex;
            align-items: center;
            margin-bottom: 1rem;
            gap: 0.5rem;
        }
        .flow-box {
            padding: 0.5rem 1rem;
            border-radius: 4px;
            font-family: monospace;
            font-size: 0.85rem;
            white-space: nowrap;
        }
        .flow-frontend { background: #2980b9; }
        .flow-backend { background: #27ae60; }
        .flow-missing { background: var(--error); opacity: 0.7; }
        .flow-arrow {
            font-size: 1.5rem;
            color: var(--text-muted);
        }
        .flow-arrow.broken { color: var(--error); }
        .flow-void {
            color: var(--error);
            font-style: italic;
        }
        
        .no-issues {
            text-align: center;
            padding: 3rem;
            color: var(--success);
            font-size: 1.5rem;
        }
        .no-issues-icon { font-size: 4rem; margin-bottom: 1rem; }
    </style>
</head>
<body>
    <h1>🔍 API Mismatch Detector Report</h1>
"""
        
        # Summary stats
        errors = sum(1 for m in self.mismatches if m.severity == 'error')
        warnings = sum(1 for m in self.mismatches if m.severity == 'warning')
        infos = sum(1 for m in self.mismatches if m.severity == 'info')
        
        html += f"""
    <div class="summary">
        <div class="stat {'error' if errors else 'success'}">
            <div class="stat-value">{errors}</div>
            <div class="stat-label">Errors</div>
        </div>
        <div class="stat {'warning' if warnings else 'success'}">
            <div class="stat-value">{warnings}</div>
            <div class="stat-label">Warnings</div>
        </div>
        <div class="stat info">
            <div class="stat-value">{infos}</div>
            <div class="stat-label">Info</div>
        </div>
        <div class="stat">
            <div class="stat-value">{len(self.api_detector.endpoints)}</div>
            <div class="stat-label">Endpoints</div>
        </div>
        <div class="stat">
            <div class="stat-value">{len(self.api_detector.api_calls)}</div>
            <div class="stat-label">API Calls</div>
        </div>
    </div>
"""
        
        if not self.mismatches:
            html += """
    <div class="no-issues">
        <div class="no-issues-icon">✅</div>
        <div>No mismatches detected!</div>
    </div>
"""
        else:
            # Visual flow diagram for errors
            error_mismatches = [m for m in self.mismatches if m.type == 'missing_endpoint']
            if error_mismatches:
                html += """
    <div class="section">
        <h2 class="section-title">🔀 Visual Flow: Broken Connections</h2>
        <div class="flow-diagram">
"""
                for m in error_mismatches[:10]:  # Limit to 10 for readability
                    if isinstance(m.source, APICall):
                        html += f"""
            <div class="flow-row">
                <div class="flow-box flow-frontend">{m.source.file}</div>
                <div class="flow-arrow">→</div>
                <div class="flow-box flow-frontend">{m.source.method} {m.source.path}</div>
                <div class="flow-arrow broken">⚡→</div>
                <div class="flow-void">∅ (no endpoint)</div>
            </div>
"""
                html += """
        </div>
    </div>
"""
            
            # Detailed mismatches by type
            by_type = defaultdict(list)
            for m in self.mismatches:
                by_type[m.type].append(m)
            
            type_info = {
                'missing_endpoint': ('🔴 Missing Endpoints', 'Frontend calls with no backend handler'),
                'method_mismatch': ('🟡 Method Mismatches', 'Wrong HTTP method used'),
                'missing_function': ('🔴 Missing Functions', 'Calls to undefined methods'),
                'orphan_endpoint': ('🔵 Orphan Endpoints', 'Defined but never called'),
            }
            
            for mtype, (title, desc) in type_info.items():
                if mtype in by_type:
                    html += f"""
    <div class="section">
        <h2 class="section-title">{title}</h2>
        <p style="color: var(--text-muted); margin-bottom: 1rem;">{desc}</p>
"""
                    for m in by_type[mtype]:
                        icon = {'error': '❌', 'warning': '⚠️', 'info': 'ℹ️'}[m.severity]
                        
                        location = ""
                        code = ""
                        if isinstance(m.source, (APICall, FunctionCall)):
                            location = f"{m.source.file}:{m.source.line}"
                            code = m.source.raw_code
                        elif isinstance(m.source, APIEndpoint):
                            location = f"{m.source.file}:{m.source.line}"
                            code = f"{m.source.methods} {m.source.path} → {m.source.function_name}()"
                        
                        html += f"""
        <div class="mismatch {m.severity}">
            <div class="mismatch-header">
                <span class="mismatch-icon">{icon}</span>
                <span class="mismatch-message">{self._escape_html(m.message)}</span>
            </div>
            <div class="mismatch-location">📍 {location}</div>
            <div class="mismatch-code">{self._escape_html(code)}</div>
            {f'<div class="mismatch-suggestion">💡 {self._escape_html(m.suggestion)}</div>' if m.suggestion else ''}
        </div>
"""
                    html += """
    </div>
"""
        
        html += """
</body>
</html>
"""
        return html
    
    def _escape_html(self, text: str) -> str:
        """Escape HTML special characters"""
        return (text
                .replace('&', '&amp;')
                .replace('<', '&lt;')
                .replace('>', '&gt;')
                .replace('"', '&quot;'))
    
    def generate_json(self) -> str:
        """Generate a JSON report"""
        data = {
            'summary': {
                'errors': sum(1 for m in self.mismatches if m.severity == 'error'),
                'warnings': sum(1 for m in self.mismatches if m.severity == 'warning'),
                'info': sum(1 for m in self.mismatches if m.severity == 'info'),
                'endpoints_scanned': len(self.api_detector.endpoints),
                'api_calls_scanned': len(self.api_detector.api_calls),
                'functions_scanned': len(self.func_detector.definitions),
            },
            'mismatches': []
        }
        
        for m in self.mismatches:
            mismatch_data = {
                'type': m.type,
                'severity': m.severity,
                'message': m.message,
                'suggestion': m.suggestion,
            }
            
            if isinstance(m.source, APICall):
                mismatch_data['source'] = {
                    'type': 'api_call',
                    'path': m.source.path,
                    'method': m.source.method,
                    'file': m.source.file,
                    'line': m.source.line,
                }
            elif isinstance(m.source, FunctionCall):
                mismatch_data['source'] = {
                    'type': 'function_call',
                    'name': m.source.full_name,
                    'file': m.source.file,
                    'line': m.source.line,
                }
            elif isinstance(m.source, APIEndpoint):
                mismatch_data['source'] = {
                    'type': 'endpoint',
                    'path': m.source.path,
                    'methods': m.source.methods,
                    'file': m.source.file,
                    'line': m.source.line,
                }
            
            data['mismatches'].append(mismatch_data)
        
        return json.dumps(data, indent=2)


def main():
    parser = argparse.ArgumentParser(
        description='Detect API mismatches in a codebase',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s /path/to/project
  %(prog)s /path/to/project --format html --output report.html
  %(prog)s /path/to/project --format json
        """
    )
    parser.add_argument('path', help='Path to the project directory')
    parser.add_argument('--format', '-f', choices=['text', 'html', 'json'], 
                       default='text', help='Output format (default: text)')
    parser.add_argument('--output', '-o', help='Output file (default: stdout)')
    parser.add_argument('--no-orphans', action='store_true',
                       help='Skip reporting orphan endpoints')
    
    args = parser.parse_args()
    
    if not os.path.isdir(args.path):
        print(f"Error: {args.path} is not a directory", file=sys.stderr)
        sys.exit(1)
    
    print(f"🔍 Scanning {args.path}...", file=sys.stderr)
    
    # Run detectors
    api_detector = APIDetector(args.path)
    api_detector.scan()
    
    func_detector = FunctionDetector(args.path)
    func_detector.scan()
    
    print(f"   Found {len(api_detector.endpoints)} endpoints, "
          f"{len(api_detector.api_calls)} API calls, "
          f"{len(func_detector.definitions)} functions", file=sys.stderr)
    
    # Analyze
    analyzer = MismatchAnalyzer(api_detector, func_detector)
    mismatches = analyzer.analyze()
    
    # Filter orphans if requested
    if args.no_orphans:
        mismatches = [m for m in mismatches if m.type != 'orphan_endpoint']
    
    # Generate report
    reporter = ReportGenerator(mismatches, api_detector, func_detector)
    
    if args.format == 'text':
        output = reporter.generate_text()
    elif args.format == 'html':
        output = reporter.generate_html()
    else:
        output = reporter.generate_json()
    
    # Write output
    if args.output:
        with open(args.output, 'w') as f:
            f.write(output)
        print(f"✅ Report written to {args.output}", file=sys.stderr)
    else:
        print(output)
    
    # Exit with error code if there are errors
    error_count = sum(1 for m in mismatches if m.severity == 'error')
    sys.exit(1 if error_count > 0 else 0)


if __name__ == '__main__':
    main()
