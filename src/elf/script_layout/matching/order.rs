//! Insertion order of top-level script statements during orphan placement.
//!
//! Orphans of different classes can alternate tens of thousands of times.
//! Each class inserts after its previous output, which may be far from
//! the end. Keep stable indices into a single allocation and build the
//! final vector of full statements once, after placement.

use super::Statement;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Position(usize);

pub(super) const END: Position = Position(usize::MAX);

#[derive(Clone, Copy)]
pub(super) enum Step<'s> {
    Output(u32),
    Command(&'s Statement),
}

struct Node<'s> {
    prev: Position,
    next: Position,
    step: Step<'s>,
}

pub(super) struct Order<'s> {
    nodes: Vec<Node<'s>>,
    first: Position,
    last: Position,
}

impl<'s> Order<'s> {
    pub(super) fn new(script: &'s [Statement]) -> Self {
        let mut order = Self {
            nodes: Vec::with_capacity(script.len()),
            first: END,
            last: END,
        };
        for statement in script {
            let step = match statement {
                Statement::Output(id) => Step::Output(*id),
                _ => Step::Command(statement),
            };
            order.insert(END, step);
        }
        order
    }

    /// Insert before `at`. Only our own positions and END are passed here.
    pub(super) fn insert(&mut self, at: Position, step: Step<'s>) -> Position {
        let pos = Position(self.nodes.len());
        let prev = match self.nodes.get_mut(at.0) {
            Some(node) => std::mem::replace(&mut node.prev, pos),
            None => std::mem::replace(&mut self.last, pos),
        };
        match self.nodes.get_mut(prev.0) {
            Some(node) => node.next = pos,
            None => self.first = pos,
        }
        self.nodes.push(Node {
            prev,
            next: at,
            step,
        });
        pos
    }

    pub(super) fn next(&self, at: Position) -> Position {
        self.nodes.get(at.0).map_or(END, |node| node.next)
    }

    pub(super) fn preceding_output(&self, at: Position) -> Option<u32> {
        let mut pos = self.nodes.get(at.0).map_or(self.last, |node| node.prev);
        while let Some(node) = self.nodes.get(pos.0) {
            if let Step::Output(id) = node.step {
                return Some(id);
            }
            pos = node.prev;
        }
        None
    }

    pub(super) fn from(
        &self,
        start: Position,
    ) -> impl DoubleEndedIterator<Item = (Position, Step<'s>)> {
        Cursor {
            nodes: &self.nodes,
            front: start,
            back: self.last,
        }
    }

    pub(super) fn outputs(&self) -> impl Iterator<Item = (Position, u32)> {
        self.from(self.first).filter_map(|(pos, step)| match step {
            Step::Output(id) => Some((pos, id)),
            Step::Command(_) => None,
        })
    }

    pub(super) fn first(&self) -> Position {
        self.first
    }

    pub(super) fn finish(self) -> Vec<Statement> {
        let mut statements = Vec::with_capacity(self.nodes.len());
        for (_, step) in self.from(self.first) {
            statements.push(match step {
                Step::Output(id) => Statement::Output(id),
                Step::Command(statement) => statement.clone(),
            });
        }
        statements
    }
}

/// Both ends are inclusive. Once the cursors meet, the last item empties
/// the range in both directions.
struct Cursor<'a, 's> {
    nodes: &'a [Node<'s>],
    front: Position,
    back: Position,
}

impl<'s> Iterator for Cursor<'_, 's> {
    type Item = (Position, Step<'s>);

    fn next(&mut self) -> Option<Self::Item> {
        let pos = self.front;
        let node = self.nodes.get(pos.0)?;
        self.front = if pos == self.back { END } else { node.next };
        Some((pos, node.step))
    }
}

impl DoubleEndedIterator for Cursor<'_, '_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        if self.front == END {
            return None;
        }
        let pos = self.back;
        let node = self.nodes.get(pos.0)?;
        if pos == self.front {
            self.front = END;
        }
        self.back = node.prev;
        Some((pos, node.step))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alternating_insertions_preserve_positions_and_both_traversal_directions() {
        let mut order = Order::new(&[]);
        let mut expected = Vec::new();
        let mut positions = Vec::new();
        for id in 0..257u32 {
            let len = expected.len();
            let offset = match id % 4 {
                0 => len,
                1 => 0,
                2 => len / 2,
                _ => len.saturating_sub(1),
            };
            let at = positions.get(offset).copied().unwrap_or(END);
            let pos = order.insert(at, Step::Output(id));
            positions.insert(offset, pos);
            expected.insert(offset, Statement::Output(id));
            assert_eq!(order.next(pos), at);
            assert_eq!(order.preceding_output(at), Some(id));
        }
        assert_eq!(order.preceding_output(order.first()), None);
        assert!(order.from(END).next_back().is_none());
        let mut cursor = order.from(order.first());
        let mut oracle = positions.iter();
        for index in 0..positions.len() {
            if index % 2 == 0 {
                assert_eq!(cursor.next().map(|item| item.0), oracle.next().copied());
            } else {
                assert_eq!(
                    cursor.next_back().map(|item| item.0),
                    oracle.next_back().copied()
                );
            }
        }
        assert!(cursor.next().is_none());
        assert!(cursor.next_back().is_none());
        drop(cursor);
        assert_eq!(order.finish(), expected);
    }
}
