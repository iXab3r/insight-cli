@native @technical
Feature: Real Ghidra facade acceptance
  These scenarios run the native facade and full gates with their own fixtures and assertions.

  @facade
  Scenario: Independent CLI processes retain isolated work and publish shared results
    Given the current insight-cli distribution has been built
    And disposable native acceptance is explicitly enabled
    When the installed multi-agent native acceptance runs
    Then the native acceptance reports success

  @full
  Scenario: The established complete native gate remains executable
    Given the current insight-cli distribution has been built
    And disposable native acceptance is explicitly enabled
    When the complete native acceptance runs
    Then the complete native gate succeeds
