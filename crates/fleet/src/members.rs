//! Who is in the fleet. Every server keeps the whole list and passes it on
//! when it connects; lists are merged, and a server that left stays marked
//! so, so that no older list brings it back.

use crate::wire::Member;

/// Adds what `incoming` knows that `members` does not; whether anything changed.
pub fn merge(members: &mut Vec<Member>, incoming: &[Member]) -> bool {
    let mut changed = false;
    for member in incoming {
        match members.iter_mut().find(|known| known.id == member.id) {
            Some(known) if member.left && !known.left => {
                known.left = true;
                changed = true;
            }
            Some(_) => {}
            None => {
                members.push(member.clone());
                changed = true;
            }
        }
    }
    changed
}

/// What a server's list may change: it adds servers, but says only of the
/// server itself that it left.
pub fn told_by(peer: &str, list: Vec<Member>) -> Vec<Member> {
    list.into_iter().filter(|m| !m.left || m.id == peer).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(id: &str, left: bool) -> Member {
        Member { id: id.into(), addr: "192.0.2.1".parse().unwrap(), port: 7700, left }
    }

    #[test]
    fn lists_merge_and_a_departure_sticks() {
        let mut members = vec![member("a", false)];
        assert!(merge(&mut members, &[member("a", false), member("b", false)]));
        assert_eq!(members.len(), 2);
        assert!(!merge(&mut members, &[member("b", false)]));
        assert!(merge(&mut members, &[member("b", true)]));
        assert!(!merge(&mut members, &[member("b", false)]), "an older list does not bring it back");
        assert!(members[1].left);
    }

    #[test]
    fn a_server_says_only_of_itself_that_it_left() {
        let mut members = vec![member("a", false), member("b", false)];
        assert!(!merge(&mut members, &told_by("b", vec![member("a", true)])));
        assert!(!members[0].left, "b cannot take a out");
        assert!(merge(&mut members, &told_by("b", vec![member("b", true), member("c", false)])));
        assert!(members[1].left && members.len() == 3);
    }
}
