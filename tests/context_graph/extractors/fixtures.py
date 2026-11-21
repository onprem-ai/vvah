# Copyright 2026 Visa, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Independently authored core-language fixtures used across extractor tests.

Every fixture starts with multibyte UTF-8 content so byte-offset handling is
exercised on every language.
"""

GO = """\
// Signal package ✓
package demo

import (
\tfmtAlias "fmt"
\t"os"
)

// Greet returns a greeting.
func Greet(name string) string {
\treturn fmtAlias.Sprintf("hello %s", name)
}

type Server struct{ Name string }

type Handler interface {
\tServe(request string) error
}

func (s *Server) start() error {
\ts.Name = "active"
\tgo Greet("one")
\tenroll(Greet)
\tos.Exit(0)
\treturn nil
}

func enroll(f func(string) string) {}
"""

PYTHON = '''\
"""Signal module ✓"""

import asyncio
from .base import Base


class Circle(Base):
    """A circle."""

    radius: float = 1.0

    @staticmethod
    def _internal():
        return None

    def area(self):
        self.radius = 2.0
        return compute(self.radius)


def compute(radius):
    asyncio.run(ignite())
    enroll(compute)
    value = Circle()
    other = value
    return radius
'''

TYPESCRIPT = """\
// signal ✓
import { helper as h, thing } from "./helper";
import Def from "./def";

export class Circle extends Base implements Figure {
  radius: number = 1;

  area(): number {
    this.radius = 2;
    return compute(this.radius);
  }
}

/** Computes the area. @param {number} r radius @returns {number} */
export function compute(r: number): number {
  return r * r;
}

const twice = (x: number): number => x * 2;
setTimeout(compute, 10);
enroll(twice);
const c = new Circle();
"""

JAVASCRIPT = """\
// signal ✓
import { util } from "./util.js";

export class Engine {
  power = 1;

  ignite() {
    this.power = 2;
    return spin(this.power);
  }
}

// Spins the engine.
export function spin(v) {
  return v + 1;
}

// Stops the engine.
function brake() {
  return 0;
}

const stop = () => 0;
setTimeout(spin, 5);
enroll(spin);
const m = new Engine();
"""

TSX = """\
// signal ✓
import { render } from "./render";

export class Panel {
  title: string = "home";

  draw(): unknown {
    return <div>{this.title}</div>;
  }
}

export function View(): unknown {
  return <Panel />;
}

render(View);
"""

JAVA = """\
// signal ✓
package demo;

import java.util.List;

interface Shape {
    double area();
}

class Base {}

public class Circle extends Base implements Shape {
    private double radius = 1.0;

    public Circle(double radius) {
        this.radius = radius;
    }

    // Computes the area.
    public double area() {
        executor.submit(this::compute);
        enroll(radius);
        return new Circle(2.0).compute();
    }

    double compute() {
        return radius * radius;
    }
}
"""

KOTLIN = """\
// signal ✓
package demo

import kotlinx.coroutines.launch

interface Shape {
    fun area(): Double
}

open class Base

class Circle(val radius: Double) : Base() {
    private val secret = 1

    fun area(): Double = compute(radius)
}

fun compute(v: Double): Double = v * v

fun bootstrap() {
    launch { }
    val c = Circle(2.0)
}
"""

CSHARP = """\
// signal ✓
namespace Gate.Geometry;

using System;

interface IShape
{
    double Area();
}

record Registry(string Name);

delegate double Calculation(double v);

class Base { }

class Circle : Base, IShape
{
    public double Radius { get; set; }
    double secret;

    public Circle(double radius)
    {
        this.Radius = radius;
    }

    public double Area()
    {
        Job.Run(Compute);
        Enroll(Compute);
        return Compute();
    }

    double Compute()
    {
        return Radius * Radius;
    }

    void Enroll(Calculation f)
    {
        f(1.0);
    }
}
"""

SCALA = """\
// signal ✓
package gate

/* preserved block comment */
import scala.collection.mutable

trait Shape {
  val sides: Int
  def area(): Double
}

class Base

class Circle(radius: Double) extends Base {
  private val secret = 1
  def area(): Double = compute(radius)
}

object Registry extends Base {
  def note(): Unit = {}
}

def compute(v: Double): Double = v * v
"""

C = """\
/* signal ✓ */
#include <stdio.h>
#include "local.h"

#define MAXIMUM 10
#define SQUARE(x) ((x) * (x))

struct Point {
    int x;
};

typedef struct Point Point;

union Value {
    int integer;
    float real;
};

enum Color { RED, BLUE };

static int hidden(int v) {
    return v;
}

int compute(int v) {
    return SQUARE(v);
}

int *create(void) {
    return 0;
}

void bootstrap(struct Point *p) {
    p->x = 1;
    pthread_create(0, 0, worker, 0);
    enroll(compute);
}
"""

CPP = """\
// signal ✓
#include <thread>

namespace geometry {

template <typename T>
class List {};

class Base {
 public:
  virtual ~Base();
  virtual double area() const;
};

class Circle : public Base {
 public:
  double radius;
  double area() const;
};

double Circle::area() const { return radius * radius; }

union Value {
  int i;
};

typedef double Real;

double compute(double v) { return v * v; }

void bootstrap() {
  Circle c;
  c.radius = 2.0;
  std::async(work);
  enroll(compute);
}

}  // namespace geometry
"""

RUST = """\
// signal ✓
use std::thread;

pub mod util;

pub trait Shape {
    fn area(&self) -> f64;
}

pub struct Circle {
    pub radius: f64,
}

pub type Alias = f64;

pub const MAXIMUM: f64 = 10.0;

macro_rules! greet {
    () => {};
}

impl Circle {
    pub fn new(radius: f64) -> Circle {
        Circle { radius }
    }

    fn internal(&self) {}
}

impl Shape for Circle {
    fn area(&self) -> f64 {
        self.radius * self.radius
    }
}

pub fn bootstrap() {
    let mut c = Circle::new(1.0);
    c.radius = 2.0;
    thread::spawn(train());
    enroll(compute);
    greet!();
}
"""

RUBY = """\
# signal ✓
require "json"
require_relative "helpers/util"

module Registry
end

class Engine < Base
  include Registry
  attr_accessor :power, :brand

  def ignite
    spin(power)
  end

  def self.create
    Thread.new { }
    new
  end
end

def spin(value)
  value + 1
end
"""

PHP = """\
<?php
// signal ✓
namespace Geometry;

use App\\Base\\Shape;

interface Drawable {
    public function draw(): void;
}

trait Recordable {
    public function enroll(): void {}
}

class Base {}

class Circle extends Base implements Drawable {
    use Recordable;

    public float $radius = 1.0;
    private int $secret = 0;

    public function draw(): void {
        $this->radius = 2.0;
        compute($this->radius);
        $this->enroll();
    }
}

function compute(float $v): float {
    return $v * $v;
}

pcntl_fork();
"""

SWIFT = """\
// signal ✓
import Foundation

protocol Shape {
    func area() -> Double
}

class Base {}

public class Circle: Base {
    var radius: Double = 1.0

    init(radius: Double) {
        self.radius = radius
    }

    public func area() -> Double {
        return compute(radius)
    }
}

actor Counter {
    var total = 0
}

extension Circle: Shape {
}

public func compute(_ v: Double) -> Double {
    return v * v
}

func bootstrap() {
    Task {
        _ = compute(2)
    }
}
"""

DART = """\
// signal ✓
import 'dart:async';
import 'dart:math' as math;
part 'part.dart';

mixin Registry {
  void note() {}
}

class Base {}

class Circle extends Base with Registry implements Comparable {
  double radius = 1.0;

  Circle(this.radius);

  factory Circle.twice() {
    return Circle(2.0);
  }

  double get area => compute(radius);

  int compareTo(dynamic other) {
    return 0;
  }
}

double compute(double v) {
  return v * v;
}

void _hidden() {}

void bootstrap() {
  final c = Circle(3.0);
  c.radius = 4.0;
  Future(retry);
  enroll(retry);
}

void retry() {}
"""

SOLIDITY = """\
// signal ✓
pragma solidity ^0.8.20;

import "./Base.sol";

contract Circle is Base {
    uint256 public radius;
    uint256 private secret;

    event Adjusted(uint256 radius);
    error InvalidRadius(uint256 value);

    modifier bounded(uint256 v) { _; }

    constructor(uint256 initial) Base(initial) {
        radius = initial;
    }

    function adjust(uint256 v) public bounded(v) {
        radius = v;
        emit Adjusted(v);
    }

    function adjust(uint256 v, bool extra) public {
        radius = v;
    }
}
"""

BY_LANGUAGE: dict[str, tuple[str, str]] = {
    "go": ("src/demo.go", GO),
    "python": ("pkg/shape.py", PYTHON),
    "typescript": ("src/app.ts", TYPESCRIPT),
    "javascript": ("src/engine.js", JAVASCRIPT),
    "tsx": ("src/panel.tsx", TSX),
    "java": ("src/Circle.java", JAVA),
    "kotlin": ("src/App.kt", KOTLIN),
    "csharp": ("src/Circle.cs", CSHARP),
    "scala": ("src/Circle.scala", SCALA),
    "c": ("src/core.c", C),
    "cpp": ("src/engine.cpp", CPP),
    "rust": ("src/lib.rs", RUST),
    "ruby": ("lib/engine.rb", RUBY),
    "php": ("src/Circle.php", PHP),
    "swift": ("Sources/Circle.swift", SWIFT),
    "dart": ("lib/circle.dart", DART),
    "solidity": ("contracts/Circle.sol", SOLIDITY),
}
