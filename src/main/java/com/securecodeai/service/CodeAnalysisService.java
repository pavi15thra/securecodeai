
package com.securecodeai.service;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.stereotype.Service;

import com.securecodeai.model.ScanResponse;
import com.securecodeai.model.VulnerabilityFinding;

@Service
public class CodeAnalysisService {

    private static final Pattern CREDENTIAL_PATTERN = Pattern.compile(
        "(?i)\\b(password|passwd|pwd|api[_-]?key|secret|token)\\b\\s*=\\s*(['\"])([^'\"]+)\\2"
    );

    // Check for potential SQL injection without using a regex
    private boolean isPotentialSqlInjectionLine(String line) {

        String[] keywords = {"SELECT", "UPDATE", "DELETE", "INSERT"};

        for (String keyword : keywords) {

            for (int i = 0; i <= line.length() - keyword.length(); i++) {

                if (!line.regionMatches(true, i, keyword, 0, keyword.length())) {
                    continue;
                }

                int keywordEnd = i + keyword.length();

                if (keywordEnd < line.length()
                        && Character.isLetterOrDigit(line.charAt(keywordEnd))) {
                    continue;
                }

                int semicolon = line.indexOf(';', keywordEnd);
                int plus = line.indexOf('+', keywordEnd);

                if (plus == -1 || (semicolon != -1 && plus > semicolon)) {
                    continue;
                }

                int variableStart = plus + 1;

                while (variableStart < line.length()
                        && Character.isWhitespace(line.charAt(variableStart))) {
                    variableStart++;
                }

                if (variableStart < line.length()
                        && (Character.isLetter(line.charAt(variableStart))
                        || line.charAt(variableStart) == '_'
                        || line.charAt(variableStart) == '$')) {

                    return true;
                }
            }
        }

        return false;
    }

    // Calculate the line number of a detected match
    private int calculateLineNumber(String sourceCode, int matchPosition) {

        int lineNumber = 1;

        for (int i = 0; i < matchPosition; i++) {

            if (sourceCode.charAt(i) == '\n') {
                lineNumber++;
            }
        }

        return lineNumber;
    }

    // Extract the source-code line containing the vulnerability
    private String extractCodeSnippet(String sourceCode, int lineNumber) {

        String[] lines = sourceCode.split("\\r?\\n", -1);

        if (lineNumber < 1 || lineNumber > lines.length) {
            return "";
        }

        return lines[lineNumber - 1].trim();
    }

    public ScanResponse analyzeCode(String sourceCode) {

        ScanResponse response = new ScanResponse();

        List<VulnerabilityFinding> findings = new ArrayList<>();

        if (sourceCode == null || sourceCode.isBlank()) {
            response.setTotalFindings(0);
            response.setStatus("INVALID_INPUT");
            response.setFindings(findings);

            return response;
        }

        // Detect hardcoded credentials
        Matcher matcher = CREDENTIAL_PATTERN.matcher(sourceCode);

        while (matcher.find()) {

            String credentialType = matcher.group(1).toLowerCase();

            VulnerabilityFinding finding = new VulnerabilityFinding();

            if (credentialType.contains("password")
                    || credentialType.equals("passwd")
                    || credentialType.equals("pwd")) {

                finding.setVulnerabilityName("Hardcoded Password");

            } else if (credentialType.contains("api")) {

                finding.setVulnerabilityName("Hardcoded API Key");

            } else if (credentialType.equals("secret")) {

                finding.setVulnerabilityName("Hardcoded Secret");

            } else {

                finding.setVulnerabilityName("Hardcoded Token");
            }

            finding.setSeverity("HIGH");

            finding.setDescription(
                "A hardcoded credential appears to be directly written in the source code."
            );

            finding.setRecommendation(
                "Remove hardcoded credentials and use environment variables or a secure secrets manager."
            );

            int lineNumber = calculateLineNumber(sourceCode, matcher.start());

            finding.setLineNumber(lineNumber);

            finding.setCodeSnippet(
                extractCodeSnippet(sourceCode, lineNumber)
            );

            findings.add(finding);
        }

        // Detect potential SQL Injection without regex
        String[] lines = sourceCode.split("\\r?\\n", -1);

        for (int i = 0; i < lines.length; i++) {

            if (isPotentialSqlInjectionLine(lines[i])) {

                VulnerabilityFinding finding = new VulnerabilityFinding();

                finding.setVulnerabilityName("SQL Injection");
                finding.setSeverity("HIGH");

                finding.setDescription(
                    "A SQL statement appears to be concatenated with a variable, "
                    + "which may allow untrusted input to alter the SQL query."
                );

                finding.setRecommendation(
                    "Use prepared statements with parameterized queries instead of "
                    + "concatenating user input directly into SQL statements."
                );

                finding.setLineNumber(i + 1);
                finding.setCodeSnippet(lines[i].trim());

                findings.add(finding);
            }
        }

        response.setTotalFindings(findings.size());
        response.setFindings(findings);

        if (findings.isEmpty()) {
            response.setStatus("NO_VULNERABILITIES_FOUND");
        } else {
            response.setStatus("VULNERABILITY_DETECTED");
        }

        return response;
    }
}
