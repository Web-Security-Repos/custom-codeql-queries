/**
 * @name Django Missing CSRF Token in Forms
 * @description Detects Django forms that don't include CSRF tokens or views that disable CSRF protection
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision medium
 * @id py/django-missing-csrf-token
 * @tags security
 *       external/cwe/cwe-352
 *       django
 *       csrf
 */

import python
import semmle.python.frameworks.Django

/**
 * Django template files with forms
 */
class DjangoFormTemplate extends File {
  DjangoFormTemplate() {
    this.getExtension() = "html" and
    this.getAbsolutePath().matches("%templates%")
  }
}

/**
 * Identifies csrf_exempt decorator usage
 */
class CSRFExemptDecorator extends Decorator {
  CSRFExemptDecorator() {
    this.getName() = "csrf_exempt" or
    exists(AttributeAccess access |
      access = this and
      access.getValue() = "csrf_exempt"
    )
  }
}

/**
 * Django views that handle POST requests
 */
class DjangoPostView extends Function {
  DjangoPostView() {
    // Class-based views
    exists(Class cls |
      cls.getASuperType().getName().matches("%View%") and
      this = cls.getAMethod() and
      this.getName() = "post"
    ) or
    // Function-based views with POST handling
    exists(If ifStmt |
      ifStmt.getScope() = this and
      exists(CompareNode comp |
        comp = ifStmt.getTest() and
        comp.getLeft().(AttributeAccess).getName() = "method" and
        comp.getComparator(0) = "==" and
        comp.getRight(0).(StringLiteral).getValue() = "POST"
      )
    )
  }
}

from AstNode issue, string message
where
  // Check for csrf_exempt usage
  exists(DjangoPostView view, CSRFExemptDecorator decorator |
    decorator.getScope() = view and
    issue = decorator and
    message = "Django view has CSRF protection explicitly disabled with @csrf_exempt"
  ) or
  // Check for forms without csrf_token in templates
  exists(DjangoFormTemplate template |
    not template.getContents().matches("%csrf_token%") and
    template.getContents().matches("%<form%") and
    template.getContents().matches("%method=\"post\"%") and
    issue = template and
    message = "Django template form appears to be missing {% csrf_token %} tag"
  )
select issue, message
