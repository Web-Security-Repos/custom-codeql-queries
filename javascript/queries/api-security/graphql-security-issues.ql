/**
 * @name GraphQL Security Issues
 * @description Detects common GraphQL security misconfigurations and vulnerabilities
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision high
 * @id js/graphql-security-issues
 * @tags security
 *       api
 *       graphql
 */

import javascript

/**
 * GraphQL schema definitions
 */
class GraphQLSchema extends DataFlow::CallNode {
  GraphQLSchema() {
    this = DataFlow::moduleImport("graphql").getAMemberCall(["GraphQLSchema", "buildSchema"]) or
    this = DataFlow::moduleImport("apollo-server").getAMemberCall("ApolloServer") or
    this = DataFlow::moduleImport("graphql-yoga").getAMemberCall("GraphQLServer")
  }
  
  DataFlow::Node getConfig() {
    result = this.getArgument(0)
  }
}

/**
 * Check for introspection enabled
 */
predicate hasIntrospectionEnabled(GraphQLSchema schema) {
  exists(DataFlow::ObjectLiteralNode config |
    config = schema.getConfig() and
    config.hasPropertyWrite("introspection", any(DataFlow::Node n | 
      n.getBooleanValue() = true
    ))
  )
}

/**
 * Check for depth limiting
 */
predicate hasDepthLimiting(GraphQLSchema schema) {
  exists(DataFlow::ObjectLiteralNode config |
    config = schema.getConfig() and
    (
      config.hasPropertyWrite("depthLimit", _) or
      config.hasPropertyWrite("validationRules", _) or
      exists(DataFlow::ArrayLiteralNode rules |
        config.hasPropertyWrite("validationRules", rules) and
        exists(DataFlow::CallNode depthLimit |
          depthLimit.getCalleeName() = "depthLimit" and
          rules.getAnElement() = depthLimit
        )
      )
    )
  )
}

/**
 * Check for query complexity limiting
 */
predicate hasComplexityLimiting(GraphQLSchema schema) {
  exists(DataFlow::ObjectLiteralNode config |
    config = schema.getConfig() and
    (
      config.hasPropertyWrite("queryComplexity", _) or
      config.hasPropertyWrite("costAnalysis", _) or
      exists(DataFlow::ArrayLiteralNode rules |
        config.hasPropertyWrite("validationRules", rules) and
        exists(DataFlow::CallNode complexity |
          complexity.getCalleeName() in ["queryComplexity", "costAnalysis"] and
          rules.getAnElement() = complexity
        )
      )
    )
  )
}

/**
 * Check for timeout configuration
 */
predicate hasTimeout(GraphQLSchema schema) {
  exists(DataFlow::ObjectLiteralNode config |
    config = schema.getConfig() and
    config.hasPropertyWrite("timeout", _)
  )
}

from GraphQLSchema schema, string issue
where
  (hasIntrospectionEnabled(schema) and 
   issue = "GraphQL schema has introspection enabled, which can leak sensitive schema information") or
  (not hasDepthLimiting(schema) and 
   issue = "GraphQL schema lacks depth limiting, making it vulnerable to deep query attacks") or
  (not hasComplexityLimiting(schema) and 
   issue = "GraphQL schema lacks query complexity limiting, making it vulnerable to resource exhaustion") or
  (not hasTimeout(schema) and
   issue = "GraphQL schema lacks timeout configuration, making it vulnerable to long-running queries")
select schema, issue
