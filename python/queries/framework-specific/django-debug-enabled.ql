/**
 * @name Django DEBUG Mode Enabled
 * @description Detects Django applications with DEBUG = True which should never be enabled in production
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision very-high
 * @id py/django-debug-enabled
 * @tags security
 *       external/cwe/cwe-489
 *       django
 *       information-disclosure
 */

import python
import semmle.python.frameworks.Django

/**
 * Identifies Django settings modules
 */
class DjangoSettingsModule extends Module {
  DjangoSettingsModule() {
    this.getName().matches("%settings%") or
    exists(ImportStar i | i.getModule() = "django.conf")
  }
}

/**
 * Identifies DEBUG = True assignments
 */
class DebugTrueAssignment extends Assignment {
  DebugTrueAssignment() {
    this.getTarget().(Name).getId() = "DEBUG" and
    this.getValue().(BooleanLiteral).booleanValue() = true and
    this.getScope() = any(DjangoSettingsModule m)
  }
}

/**
 * Check if DEBUG is conditionally set based on environment
 */
predicate hasEnvironmentCheck(Assignment a) {
  exists(If ifStmt |
    ifStmt.getASubStatement() = a.getAFlowNode().getNode() or
    exists(FunctionCall call |
      call.getFunc().(Name).getId() = ["getenv", "get"] and
      call.getArg(0).(StringLiteral).getValue().matches("%ENV%")
    )
  )
}

from DebugTrueAssignment debug
where not hasEnvironmentCheck(debug)
select debug, "Django DEBUG mode is enabled. This should never be True in production as it exposes sensitive information"
