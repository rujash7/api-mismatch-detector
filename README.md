# API Mismatch Detector

A static analysis tool that scans codebases to find mismatches between frontend API calls and backend endpoint definitions, as well as function calls to undefined methods.

## Features

- **Missing Endpoint Detection**: Finds frontend `fetch()` or `axios` calls that don't have a corresponding backend route
- **Method Mismatch Detection**: Finds calls using wrong HTTP methods (e.g., POST to a GET-only endpoint)
- **Missing Function Detection**: Finds calls to class methods that don't exist
- **Orphan Endpoint Detection**: Finds backend routes that are never called from the frontend
- **Visual Reports**: Generates HTML reports with flow diagrams showing broken connections

## Supported Frameworks

### Backend
- Flask (`@app.route`, `@blueprint.route`)
- FastAPI (`@app.get`, `@router.post`, etc.)

### Frontend
- `fetch()` API calls
- Axios (`axios.get`, `axios.post`, etc.)

## Usage

```bash
# Basic text output
python detector.py /path/to/project

# HTML report with visual diagrams
python detector.py /path/to/project --format html --output report.html

# JSON output for CI/CD integration
python detector.py /path/to/project --format json

# Skip orphan endpoint warnings
python detector.py /path/to/project --no-orphans
```

## Output Formats

### Text (default)
```
======================================================================
API MISMATCH DETECTOR REPORT
======================================================================

Summary: 2 errors, 0 warnings, 3 info
Scanned: 15 endpoints, 12 API calls, 45 functions

🔴 MISSING ENDPOINTS (Frontend calls with no backend)
------------------------------------------------------------
  ❌ No backend endpoint found for POST /api/devices/123/protection-rules
     📍 static/js/app.js:711
     📝 fetch(`/api/devices/${this.currentDeviceId}/protection-rules`
     💡 Did you mean: /api/protection-rules?
```

### HTML
Generates a styled report with:
- Summary statistics
- Visual flow diagrams showing broken connections
- Detailed mismatch listings with code snippets

### JSON
Machine-readable format for CI/CD integration:
```json
{
  "summary": {
    "errors": 2,
    "warnings": 0,
    "info": 3
  },
  "mismatches": [...]
}
```

## Exit Codes

- `0`: No errors found
- `1`: One or more errors detected

## Example

```bash
# Scan the grapheneos-backup-manager project
python detector.py ../grapheneos-backup-manager --format html -o report.html

# Open the report
open report.html  # macOS
xdg-open report.html  # Linux
```

## Limitations

- Template literal paths with complex expressions may not be fully parsed
- Does not track dynamic endpoint registration
- Does not analyze WebSocket connections
- Function call detection is limited to `ClassName.method()` patterns
