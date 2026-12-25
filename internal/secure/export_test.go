// ABOUTME: Gives the external tests of the package access to the event writer's slots.
// ABOUTME: Compiled only into the test binary.
package secure

// OccupySlots takes every slot of the background writes and returns a function that frees them.
func (w *EventWriter) OccupySlots() (release func()) {
	for range cap(w.sem) {
		w.sem <- struct{}{}
	}
	return func() {
		for range cap(w.sem) {
			<-w.sem
		}
	}
}
